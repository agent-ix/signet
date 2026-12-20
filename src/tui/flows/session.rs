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

#[implements("FR-007-AC-5")]
fn subject(saved: &SessionView) -> Vec<Section> {
    let (principal, statement) = workflow::session_subject(saved);
    match statement {
        Some(request) => screens::request_summary(request),
        None => vec![field("Signer name", principal)],
    }
}
/// Reconcile the chosen session, then offer what the core still admits.
#[implements("FR-007-AC-5", "FR-007-AC-10", "FR-012-AC-5")]
pub(super) fn status(view: &mut View<'_, '_>) -> FlowResult<Screen> {
    let root = view.selected.sessions();
    let entries = workflow::list(&root)?;
    let title = "Choose a session (resume never repeats signing)";
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let id = {
        use crate::workflow::registration;
        let mut notes = session_notes(&entries);
        let registrations = registration::list(view.selected.home).unwrap_or_else(|error| {
            notes.push(screens::error_section("Registration storage", &error));
            Vec::new()
        });
        if entries.is_empty() && registrations.is_empty() && notes.is_empty() {
            return Ok(no_saved_sessions());
        }
        let mut options: Vec<_> = entries
            .iter()
            .map(|entry| (session_label(entry), (false, entry.session_id)))
            .collect();
        for (id, registration) in registrations {
            let short = id.to_string();
            let short = short.get(..8).unwrap_or(&short);
            match registration {
                Ok(saved) => options.push((
                    format!("Registration · {} · {short}", saved.plan.principal()),
                    (true, saved.id),
                )),
                Err(error) => notes.push(screens::error_section(
                    &format!("Registration {short}"),
                    &error,
                )),
            }
        }
        if options.is_empty() {
            return Ok(Screen::new(
                ScreenKind::Session,
                "Saved registrations",
                notes,
            ));
        }
        let (integrated, id) = view.pick_from(ScreenKind::Choice, title, notes, options)?;
        if integrated {
            return super::super::registration::resume(view, id);
        }
        id
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let id = {
        if entries.is_empty() {
            return Ok(no_saved_sessions());
        }
        choose(view, title, &entries)?
    };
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
        Ok(saved) => {
            let mut screen = screens::session_screen(&workflow::summary(&saved), observed.as_ref());
            screen.sections.splice(0..0, subject(&saved));
            screen
        }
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

fn no_saved_sessions() -> Screen {
    nothing_listed("Enroll a signer or import a request to start one.")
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
        (
            Operation::Response,
            Artifact::Response,
            "Requester · signed response",
        ),
        (
            Operation::Evidence,
            Artifact::Evidence,
            "Reviewer · public evidence",
        ),
    ]
    .into_iter()
    .filter(|(operation, ..)| offered.contains(operation))
    .map(|(_, artifact, label)| (label.to_owned(), artifact))
    .collect();
    let saved = SessionView::read(&root, id)?;
    let mut sections = subject(&saved);
    let artifact = view.pick_from(
        ScreenKind::Choice,
        "What should be written?",
        sections.clone(),
        options,
    )?;
    let path = view.ask(
        "Save export to",
        "Choose a new file. Signet preserves existing files.",
    )?;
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
    sections.push(field("Output", path));
    let next = match artifact {
        Artifact::Response => "Return this signed response to the requester for verification.",
        Artifact::Evidence => {
            "Send this public evidence to the reviewer. Keep trust records separately."
        }
    };
    sections.push(Section::Text(next.into()));
    Ok(Screen::new(
        ScreenKind::Evidence,
        "Public artifact exported",
        sections,
    ))
}
