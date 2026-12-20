// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Choose an existing identity explicitly or start a separate enrollment.
use std::path::Path;

use ix_trace_rs::implements;

use super::{
    enroll, screens, Dashboard, FlowResult, Screen, ScreenKind, Section, Selected, TerminalOwner,
    View,
};
use crate::workflow::{self, key_sets::KeySet, PolicyOverview};

#[implements("FR-007-AC-17")]
pub(in crate::tui) fn manage(
    owner: &mut TerminalOwner,
    app: &mut Dashboard,
    selected: &mut Selected<'_>,
    initial: &Path,
) -> FlowResult<Screen> {
    let mut choices = Vec::new();
    let default_policy = selected.home.join("policy");
    let initial = if KeySet::for_policy(selected.home, initial) == KeySet::default() {
        initial
    } else {
        &default_policy
    };
    for set in KeySet::list(selected.home)? {
        let name = match workflow::policy_overview(&set.policy(selected.home, initial)) {
            PolicyOverview::Signer(name) => name,
            PolicyOverview::Verifier(name) => format!("Trusts {name}"),
            PolicyOverview::Attention(_) => "Needs attention".into(),
            PolicyOverview::Unconfigured => "Not configured".into(),
        };
        let mark = if set == selected.set {
            "Active · "
        } else {
            ""
        };
        choices.push((format!("{mark}{} · {name}", set.label()), Some(set)));
    }
    choices.push(("Register a new key set".into(), None));
    let mut view = View {
        owner,
        app,
        selected,
    };
    let choice = view.pick_from(
        ScreenKind::Choice,
        "Manage keys",
        vec![
            Section::Text("Select a key set to inspect its fingerprints or switch to it.".into()),
            Section::Note(
                "Switching lasts until you quit. Each set keeps its own saved sessions.".into(),
            ),
        ],
        choices,
    )?;
    let set = choice.unwrap_or_else(KeySet::fresh);
    let candidate = Selected {
        home: selected.home,
        keygen: selected.keygen,
        verifier: selected.verifier,
        policy: set.policy(selected.home, initial),
        set,
    };
    let screen = if choice.is_none() {
        let mut registration = View {
            owner,
            app,
            selected: &candidate,
        };
        // Esc before confirmation must not activate an empty set. If a child
        // failed, keep the new session accessible from Manage keys.
        enroll::run(&mut registration)?
    } else {
        let (mut details, _) = screens::overview(&candidate.policy);
        if matches!(
            workflow::policy_overview(&candidate.policy),
            PolicyOverview::Signer(_) | PolicyOverview::Verifier(_)
        ) {
            let public = workflow::signer_enrollment(&candidate.policy)?;
            for key in public.keys().iter() {
                details.sections.push(screens::field(
                    &format!("{:?} · {}", key.role, key.key_type.keygen_name()),
                    key.fingerprint.clone(),
                ));
            }
        }
        let label = if set == selected.set {
            "Keep using this set"
        } else {
            "Use this key set"
        };
        details.sections.push(Section::Note(
            "Only this window changes. Your other keys stay in place.".into(),
        ));
        if owner.choose_screen(
            app,
            Screen::choice(
                ScreenKind::Choice,
                &format!("Key set · {}", set.label()),
                details.sections,
                &[label, "Back"],
            ),
        )? != 0
        {
            return Err(super::FlowError::Back);
        }
        screens::overview(&candidate.policy).0
    };
    *selected = candidate;
    app.selected = screens::overview(&selected.policy).1.index();
    Ok(screen)
}
