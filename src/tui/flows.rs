// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! One flow per menu action. A flow collects public input, asks the core what
//! is offered and calls it; it decides no admission.
mod enroll;
pub(super) use enroll::run as enroll;
#[cfg(all(test, target_os = "linux"))]
pub(super) use enroll::run_native_fixture as enroll_native_fixture;
mod manage;
pub(super) use manage::manage;
mod request;
mod session;
mod sign;
mod trust;
mod verify;

use std::path::{Path, PathBuf};

use ix_trace_rs::implements;
use uuid::Uuid;

use super::owner::{FlowError, FlowResult, TerminalOwner};
use super::screens;
use super::view::{Dashboard, MenuAction, Screen, ScreenKind, Section, Tone};
use crate::acceptance::PolicySources;
use crate::identity::LocalPolicy;
use crate::openssh::OpenSsh;
use crate::session::{HomeOperation, Operation};
use crate::statement::Response;
use crate::workflow::{self, SessionEntry};
use crate::{ErrorLayer, Result};

/// What the command line selected for this view.
pub(super) struct Selected<'a> {
    pub(super) home: &'a Path,
    pub(super) set: crate::workflow::key_sets::KeySet,
    pub(super) keygen: &'a Path,
    pub(super) policy: LocalPolicy,
    pub(super) verifier: &'a PolicySources,
}
impl Selected<'_> {
    fn sessions(&self) -> PathBuf {
        self.set.root(self.home).join("sessions")
    }
    /// Built only by an operation that runs it.
    #[implements("FR-007-AC-12")]
    pub(super) fn tool(&self) -> Result<OpenSsh> {
        OpenSsh::new(self.keygen)
    }
}

/// The view, its owner and the selection every flow works with.
pub(super) struct View<'v, 'a> {
    pub(super) owner: &'v mut TerminalOwner,
    pub(super) app: &'v mut Dashboard,
    pub(super) selected: &'v Selected<'a>,
}
impl View<'_, '_> {
    #[implements("FR-007-AC-5", "FR-007-AC-7")]
    fn edit(&mut self, draft: &mut impl super::view::form::Draft) -> FlowResult<()> {
        self.owner.edit(self.app, draft, None)
    }
    #[implements("FR-007-AC-5")]
    fn ask(&mut self, label: &str, hint: &str) -> FlowResult<String> {
        self.owner.ask(self.app, label, hint)
    }
    fn pick_from<T>(
        &mut self,
        kind: ScreenKind,
        title: &str,
        sections: Vec<Section>,
        options: Vec<(String, T)>,
    ) -> FlowResult<T> {
        let (labels, values): (Vec<String>, Vec<T>) = options.into_iter().unzip();
        let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
        let screen = Screen::choice(kind, title, sections, &labels);
        let index = self.owner.choose_screen(self.app, screen)?;
        values.into_iter().nth(index).ok_or(FlowError::Back)
    }
    #[implements("FR-007-AC-7")]
    fn review(&mut self, screen: Screen) -> FlowResult<bool> {
        self.owner.review(self.app, screen)
    }
    fn confirm(&mut self, screen: Screen) -> FlowResult<()> {
        self.owner.confirm(self.app, screen)
    }
    fn progress<T: Send>(
        &mut self,
        label: &str,
        operation: impl FnOnce() -> Result<T> + Send,
    ) -> FlowResult<T> {
        self.owner.progress(self.app, label, operation)
    }
    /// The core's refusal of an operation the selected policy does not offer.
    #[implements("FR-007-AC-10")]
    fn require(&self, operation: HomeOperation) -> Result<()> {
        workflow::require_home(&self.selected.policy, operation)
    }
    /// The core's refusal of an operation a saved session does not offer now.
    #[implements("FR-007-AC-10", "FR-012-AC-4")]
    fn require_session(&self, id: Uuid, operation: Operation) -> Result<()> {
        workflow::offered_operations(&self.selected.sessions(), id)
            .into_iter()
            .find(|(offered, _)| *offered == operation)
            .map_or(Ok(()), |(_, admission)| admission)
    }
    /// The saved sessions that offer any of `operations`, with what each offers.
    #[implements("FR-007-AC-10")]
    fn offering(&self, operations: &[Operation]) -> Result<Vec<SessionEntry>> {
        let root = self.selected.sessions();
        Ok(workflow::list(&root)?
            .into_iter()
            .filter(|entry| {
                admitted(&root, entry.session_id)
                    .iter()
                    .any(|operation| operations.contains(operation))
            })
            .collect())
    }
}
/// The operations the core offers for a session now.
fn admitted(root: &Path, id: Uuid) -> Vec<Operation> {
    workflow::offered_operations(root, id)
        .into_iter()
        .filter_map(|(operation, admission)| admission.is_ok().then_some(operation))
        .collect()
}
/// A list row: kind and stage first, so a narrow view keeps them.
#[implements("FR-007-AC-10")]
fn session_label(entry: &SessionEntry) -> String {
    let id = entry.session_id.to_string();
    let short = id.get(..8).unwrap_or(&id);
    match &entry.summary {
        Some(summary) => format!(
            "{} · {} · {short}",
            summary.kind_name(),
            summary.stage_name()
        ),
        None => format!("unreadable · {short}"),
    }
}
/// What each listed session can do next, or why it cannot be read.
#[implements("FR-007-AC-10")]
fn session_notes(entries: &[SessionEntry]) -> Vec<Section> {
    entries
        .iter()
        .filter_map(|entry| match (&entry.summary, &entry.refusal) {
            (Some(summary), _) => Some(Section::Note(format!(
                "{}  {}",
                entry
                    .session_id
                    .simple()
                    .to_string()
                    .get(..8)
                    .unwrap_or_default(),
                summary.next_action
            ))),
            (None, Some(refusal)) => Some(screens::refusal_section(
                &entry.session_id.to_string(),
                refusal,
            )),
            (None, None) => None,
        })
        .collect()
}
fn nothing_listed(text: &str) -> Screen {
    screens::result("No sessions", Vec::new(), text)
}
fn read_response(path: &str) -> Result<Response> {
    Response::decode(&crate::session::read_bounded(
        Path::new(path),
        ErrorLayer::Request,
    )?)
}

/// Run the flow of one menu action.
#[implements("FR-007-AC-5", "FR-007-AC-7", "FR-007-AC-10")]
pub(super) fn run(
    view: &mut View<'_, '_>,
    action: MenuAction,
    enroll: impl FnOnce(&mut View<'_, '_>) -> FlowResult<Screen>,
) -> FlowResult<Screen> {
    match action {
        MenuAction::Setup => setup(view),
        MenuAction::Enroll => enroll(view),
        MenuAction::CreateRequest => request::run(view),
        MenuAction::Sign => sign::run(view),
        MenuAction::Verify => verify::run(view),
        MenuAction::Status => session::status(view),
        MenuAction::Export => session::export(view),
        MenuAction::Trust => trust::run(view),
        MenuAction::Manage | MenuAction::Exit => Err(FlowError::Back),
    }
}
#[implements(
    "FR-005-AC-6",
    "FR-007-AC-5",
    "FR-007-AC-10",
    "FR-007-AC-16",
    "FR-018-AC-19"
)]
fn setup(view: &mut View<'_, '_>) -> FlowResult<Screen> {
    view.require(HomeOperation::Setup)?;
    let tool = view.selected.tool()?;
    let (report, host) = view.progress("Checking OpenSSH, FIDO and USB devices…", || {
        Ok((workflow::setup(&tool)?, super::host::inspect(&tool)))
    })?;
    let (local, next) = screens::overview(&view.selected.policy);
    view.app.selected = next.index();
    let mut details = screens::setup_details(&report, host.platform);
    let policy_error = local.kind == ScreenKind::Error;
    let mut local_sections = local.sections;
    if policy_error {
        details.sections.splice(..0, local_sections.drain(..));
    }
    let summary = if report.storage_refusal.is_some() {
        vec![Section::Text(report.next_action.into())]
    } else if policy_error {
        vec![
            screens::status("Local policy", "Needs attention", Tone::Negative),
            Section::Text("Press F2 to see what needs repair.".into()),
        ]
    } else if next == MenuAction::Enroll {
        vec![
            screens::field("Local signer", "Not set up"),
            Section::Text("Choose Set up signing or Trust a signer.".into()),
        ]
    } else {
        local_sections
    };
    let mut refusals = Vec::new();
    for (_, offer) in workflow::home_offers(&view.selected.policy) {
        if let Err(error) = offer {
            refusals.push(screens::error_section("Local policy", &error));
        }
    }
    if !refusals.is_empty() {
        details
            .sections
            .push(Section::Heading("UNAVAILABLE ACTIONS".into()));
        details.sections.extend(refusals);
    }
    view.app.evidence = Some(details);
    Ok(screens::setup_summary(&report, &host, summary))
}
