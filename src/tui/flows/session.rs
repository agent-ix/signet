// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Saved sessions: inspect, do what the core still offers, and export results.
use std::path::Path;

use ix_trace_rs::implements;
use uuid::Uuid;

use super::super::owner::{FlowError, FlowResult};
use super::super::screens::{self, field};
use super::super::view::{Screen, ScreenKind, Section};
use super::{admitted, enroll, nothing_listed, session_label, session_notes, sign, View};
use crate::session::{Operation, Session, SessionView};
use crate::workflow::{self, FreshOutput, SessionEntry};

/// What can follow from the status of a session.
#[derive(Clone, Copy)]
enum Follow {
    Enroll,
    Sign,
    Publish,
    Retry,
    Archive,
    Leave,
}
/// The offered follow-ups, each named by the core operation that admits it.
const FOLLOWS: [(Operation, Follow, &str); 5] = [
    (
        Operation::GenerateOrImport,
        Follow::Enroll,
        "Continue the enrollment",
    ),
    (Operation::Sign, Follow::Sign, "Sign"),
    (
        Operation::Publish,
        Follow::Publish,
        "Publish this exact identity",
    ),
    (
        Operation::Retry,
        Follow::Retry,
        "Retry: return the attempt without a signature",
    ),
    (
        Operation::Archive,
        Follow::Archive,
        "Archive: move it out of the listing",
    ),
];

fn choose(view: &mut View<'_, '_>, title: &str, entries: &[SessionEntry]) -> FlowResult<Uuid> {
    let options = entries
        .iter()
        .map(|entry| (session_label(entry), entry.session_id))
        .collect();
    view.pick_from(ScreenKind::Choice, title, session_notes(entries), options)
}

/// Reconcile the chosen session, then offer what the core still admits.
#[implements("FR-007-AC-5", "FR-007-AC-10", "FR-012-AC-5")]
pub(super) fn status(view: &mut View<'_, '_>) -> FlowResult<Screen> {
    let root = view.selected.sessions();
    let entries = workflow::list(&root)?;
    if entries.is_empty() {
        return Ok(nothing_listed(
            "Enroll a signer or import a request to start one.",
        ));
    }
    let id = choose(
        view,
        "Choose a session (resume never repeats signing)",
        &entries,
    )?;
    let policy = &view.selected.policy;
    let mut observed = None;
    if admitted(&root, id).contains(&Operation::Reconcile) {
        let tool = view.selected.tool()?;
        let mut session = Session::open(&root, id)?;
        observed = view
            .progress(
                "Reconciling exact existing artifacts; no signing or creation…",
                || workflow::reconcile(&mut session, &tool, policy),
            )?
            .refusal;
    }
    let offered = admitted(&root, id);
    // An unreadable session has only its refusal to show.
    let shown = match SessionView::read(&root, id) {
        Ok(saved) => screens::session_screen(&workflow::summary(&saved), observed.as_ref()),
        Err(error) => Screen::new(
            ScreenKind::Session,
            "Saved operation",
            vec![
                field("Session", id.to_string()),
                screens::error_section("Unreadable", &error),
            ],
        ),
    };
    let options: Vec<(String, Follow)> = FOLLOWS
        .iter()
        .filter(|(operation, ..)| offered.contains(operation))
        .map(|&(_, follow, label)| (label.to_owned(), follow))
        .chain([("Leave it for later".to_owned(), Follow::Leave)])
        .collect();
    let follow = view.pick_from(
        ScreenKind::Session,
        "Saved operation",
        shown.sections.clone(),
        options,
    );
    match follow {
        Ok(Follow::Leave) | Err(FlowError::Back) => Ok(shown),
        Ok(follow) => carry_out(view, id, follow),
        Err(other) => Err(other),
    }
}

fn consequence(title: &str, text: &str, yes: &str) -> Screen {
    Screen::choice(
        ScreenKind::Confirm,
        title,
        vec![Section::Text(text.into())],
        &[yes, "Back"],
    )
}

#[implements("FR-007-AC-10", "FR-012-AC-4")]
fn carry_out(view: &mut View<'_, '_>, id: Uuid, follow: Follow) -> FlowResult<Screen> {
    let root = view.selected.sessions();
    match follow {
        Follow::Leave => Err(FlowError::Back),
        Follow::Enroll => {
            let tool = view.selected.tool()?;
            let mut session = Session::open(&root, id)?;
            view.confirm(screens::continuation_confirmation(&workflow::summary(
                &session,
            )))?;
            enroll::complete(view, &tool, &mut session)
        }
        Follow::Sign => {
            let tool = view.selected.tool()?;
            let mut session = Session::open(&root, id)?;
            sign::sign(view, &tool, &mut session)
        }
        Follow::Publish => {
            view.confirm(consequence(
                "Publish recovered identity",
                "Publishing updates the selected local trust policy; key creation is never repeated.",
                "Publish this exact identity",
            ))?;
            let tool = view.selected.tool()?;
            let mut session = Session::open(&root, id)?;
            enroll::complete(view, &tool, &mut session)
        }
        Follow::Retry => {
            view.confirm(consequence(
                "Retry this signing session",
                "The attempt is returned without a signature, so it can be signed again.",
                "Return the attempt",
            ))?;
            let mut session = Session::open(&root, id)?;
            view.progress("Returning the attempt…", || workflow::retry(&mut session))?;
            Ok(screens::session_screen(&workflow::summary(&session), None))
        }
        Follow::Archive => {
            view.confirm(consequence(
                "Archive this session",
                "The session directory moves out of the listing. Nothing in it is removed.",
                "Archive it",
            ))?;
            let archived = view.progress("Archiving…", || workflow::archive(&root, id))?;
            Ok(screens::result(
                "Session archived",
                vec![
                    field("Session", archived.session_id.to_string()),
                    field("Moved to", archived.location.display().to_string()),
                ],
                "Choose another action.",
            ))
        }
    }
}

#[derive(Clone, Copy)]
enum Artifact {
    Response,
    Evidence,
}

/// Write the Response or the public evidence of a session that offers one.
#[implements("FR-007-AC-10", "FR-007-AC-11", "FR-006-AC-9")]
pub(super) fn export(view: &mut View<'_, '_>) -> FlowResult<Screen> {
    let root = view.selected.sessions();
    let entries = view.offering(&[Operation::Response, Operation::Evidence])?;
    if entries.is_empty() {
        return Ok(nothing_listed(
            "No session has a result to export. Sign a request first.",
        ));
    }
    let id = choose(view, "Choose a session to export", &entries)?;
    let offered = admitted(&root, id);
    let options = [
        (Operation::Response, Artifact::Response, "The Response"),
        (Operation::Evidence, Artifact::Evidence, "Public evidence"),
    ]
    .into_iter()
    .filter(|(operation, ..)| offered.contains(operation))
    .map(|(_, artifact, label)| (label.to_owned(), artifact))
    .collect();
    let artifact = view.pick("What should be written?", options)?;
    let saved = SessionView::read(&root, id)?;
    let path = view.ask("Fresh public output path", "")?;
    // The output is checked before anything is reverified.
    let output = FreshOutput::reserve(Path::new(&path))?;
    match artifact {
        Artifact::Response => {
            let response = workflow::response(&saved)?;
            view.progress("Writing the verified Response…", || {
                output.write(&response)
            })?;
        }
        Artifact::Evidence => {
            let tool = view.selected.tool()?;
            let selected = view.selected;
            view.progress(
                "Reverifying and selecting public evidence fields…",
                || {
                    let evidence = workflow::export(
                        &saved,
                        &tool,
                        &selected.policy,
                        &selected.verifier.select()?,
                    )?;
                    output.write(&evidence)
                },
            )?;
        }
    }
    Ok(Screen::new(
        ScreenKind::Evidence,
        "Public artifact exported",
        vec![
            field("Output", path),
            Section::Text("Only the public request, signature and observations are in it.".into()),
            Section::Note("Keep local trust anchors independently.".into()),
        ],
    ))
}
