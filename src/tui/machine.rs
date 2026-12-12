// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The terminal view's states and the one table of how it moves between them,
//! as `spec/objects/signet-terminal-machine.md` declares it. No terminal, file
//! or core access.
use ix_trace_rs::implements;

use super::owner::terminal_refusal;
use crate::Result;

/// Where the view is.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum State {
    /// Menu plus the last view.
    #[default]
    Dashboard,
    /// A list.
    Choosing,
    /// One public field.
    Entering,
    /// A consequence awaiting an explicit yes.
    Confirming,
    /// A core operation without a terminal child.
    Working,
    /// OpenSSH owns the terminal.
    HandedOff,
    /// The terminal is restored.
    Exited,
}
/// What moves the view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Event {
    SelectAction,
    NeedInput,
    Submit,
    AskConfirmation,
    Confirm,
    HandOff,
    Restore,
    Finish,
    Fail,
    Back,
    Quit,
    DeferredQuit,
}
/// The facts the guards read.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Facts {
    pub(super) operation_offered: bool,
    pub(super) input_present: bool,
    pub(super) operator_confirmed: bool,
    pub(super) child_requires_terminal: bool,
    pub(super) child_spawned: bool,
    pub(super) child_reaped: bool,
    pub(super) operation_returned: bool,
    pub(super) interrupt_pending: bool,
}
/// The named guards.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Guard {
    Always,
    Offer,
    Submit,
    Confirm,
    HandOff,
    Restore,
    ChildGone,
    DeferredQuit,
}
impl Guard {
    #[implements("FR-007-AC-3", "FR-007-AC-13")]
    const fn holds(self, facts: Facts) -> bool {
        match self {
            Self::Always => true,
            Self::Offer => facts.operation_offered,
            Self::Submit => facts.input_present,
            Self::Confirm => facts.operator_confirmed && facts.operation_offered,
            Self::HandOff => facts.operator_confirmed && facts.child_requires_terminal,
            Self::Restore => facts.child_reaped,
            Self::ChildGone => facts.child_reaped || !facts.child_spawned,
            Self::DeferredQuit => facts.operation_returned && facts.interrupt_pending,
        }
    }
}

use Event as E;
use Guard as G;
use State as S;
/// Every transition: from, to, trigger and guard.
pub(super) const TRANSITIONS: &[(State, State, Event, Guard)] = &[
    (S::Dashboard, S::Choosing, E::SelectAction, G::Offer),
    (S::Dashboard, S::Entering, E::NeedInput, G::Always),
    (S::Dashboard, S::Working, E::SelectAction, G::Offer),
    (S::Choosing, S::Choosing, E::NeedInput, G::Always),
    (S::Choosing, S::Entering, E::NeedInput, G::Always),
    (S::Choosing, S::Confirming, E::AskConfirmation, G::Always),
    (S::Choosing, S::Working, E::Submit, G::Submit),
    (S::Entering, S::Entering, E::NeedInput, G::Always),
    (S::Entering, S::Choosing, E::Submit, G::Submit),
    (S::Entering, S::Confirming, E::AskConfirmation, G::Always),
    (S::Entering, S::Working, E::Submit, G::Submit),
    (S::Confirming, S::Working, E::Confirm, G::Confirm),
    (S::Confirming, S::HandedOff, E::HandOff, G::HandOff),
    (S::Working, S::Choosing, E::NeedInput, G::Always),
    (S::Working, S::Entering, E::NeedInput, G::Always),
    (S::Working, S::Confirming, E::AskConfirmation, G::Always),
    (S::Working, S::HandedOff, E::HandOff, G::HandOff),
    (S::Working, S::Dashboard, E::Finish, G::Always),
    (S::Working, S::Dashboard, E::Fail, G::Always),
    (S::HandedOff, S::Choosing, E::Restore, G::Restore),
    (S::HandedOff, S::Working, E::Restore, G::Restore),
    (S::HandedOff, S::Dashboard, E::Fail, G::ChildGone),
    (S::Choosing, S::Dashboard, E::Back, G::Always),
    (S::Entering, S::Dashboard, E::Back, G::Always),
    (S::Confirming, S::Dashboard, E::Back, G::Always),
    (S::Dashboard, S::Exited, E::Quit, G::Always),
    (S::Choosing, S::Exited, E::Quit, G::Always),
    (S::Entering, S::Exited, E::Quit, G::Always),
    (S::Confirming, S::Exited, E::Quit, G::Always),
    (S::Working, S::Exited, E::DeferredQuit, G::DeferredQuit),
];

/// The view's current state.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Machine {
    state: State,
}
impl Machine {
    pub(super) const fn state(self) -> State {
        self.state
    }
    /// Move to `to` by a declared transition whose guard holds. Staying on the
    /// dashboard is not a transition.
    #[implements("FR-007-AC-3", "FR-007-AC-10", "FR-007-AC-13")]
    pub(super) fn go(&mut self, to: State, facts: Facts) -> Result<()> {
        if self.state == State::Dashboard && to == State::Dashboard {
            return Ok(());
        }
        let allowed = TRANSITIONS.iter().any(|&(from, target, _, guard)| {
            from == self.state && target == to && guard.holds(facts)
        });
        if !allowed {
            return Err(terminal_refusal(
                "the terminal view refused an undeclared or unguarded step",
            ));
        }
        self.state = to;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use ix_trace_rs::trace;

    use super::*;
    use crate::{ErrorCode, ErrorLayer};

    const DOCUMENT: &str = include_str!("../../spec/objects/signet-terminal-machine.md");

    fn snake(name: &str) -> String {
        let mut out = String::new();
        for (index, c) in name.chars().enumerate() {
            if c.is_uppercase() && index > 0 {
                out.push('_');
            }
            out.extend(c.to_lowercase());
        }
        out
    }

    /// PM-154 and PM-155.
    #[test]
    #[trace("FR-007-AC-3", "FR-007-AC-13")]
    fn the_terminal_table_is_the_documents() {
        let section = DOCUMENT.split("## Transitions").nth(1).unwrap();
        let section = section.split("\n## ").next().unwrap();
        let declared: BTreeSet<(String, String, String, String)> = section
            .lines()
            .filter(|line| line.starts_with('|'))
            .skip(2)
            .map(|line| {
                let cells: Vec<&str> = line.split('|').map(str::trim).collect();
                (
                    cells[1].into(),
                    cells[2].into(),
                    cells[3].into(),
                    cells[4].into(),
                )
            })
            .collect();
        let actual: BTreeSet<_> = TRANSITIONS
            .iter()
            .map(|(from, to, event, guard)| {
                let guard = match guard {
                    Guard::Always => String::new(),
                    guard => format!("{guard:?}Guard"),
                };
                (
                    snake(&format!("{from:?}")),
                    snake(&format!("{to:?}")),
                    snake(&format!("{event:?}")),
                    guard,
                )
            })
            .collect();
        assert_eq!(actual, declared);
    }

    fn at(state: State) -> Machine {
        Machine { state }
    }

    /// PM-154, PM-155 and PM-158: no handoff without a confirmation, no restore
    /// before the child is reaped, no deferred quit before the operation
    /// returned with an interrupt held.
    #[test]
    #[trace("FR-007-AC-3", "FR-007-AC-13")]
    fn guards_refuse_early_restore_and_early_quit() {
        let refused = |from: State, to: State, facts: Facts| {
            let mut machine = at(from);
            let error = machine.go(to, facts).unwrap_err();
            assert_eq!(
                (error.code, error.layer),
                (ErrorCode::Terminal, ErrorLayer::Terminal)
            );
            assert_eq!(machine.state(), from, "a refusal changes nothing");
        };
        let confirmed = Facts {
            operator_confirmed: true,
            child_requires_terminal: true,
            ..Facts::default()
        };
        refused(State::Confirming, State::HandedOff, Facts::default());
        refused(State::Choosing, State::HandedOff, confirmed);
        at(State::Confirming)
            .go(State::HandedOff, confirmed)
            .unwrap();
        let running = Facts {
            child_spawned: true,
            ..confirmed
        };
        for to in [State::Choosing, State::Working, State::Dashboard] {
            refused(State::HandedOff, to, running);
        }
        let reaped = Facts {
            child_reaped: true,
            ..running
        };
        at(State::HandedOff).go(State::Working, reaped).unwrap();
        // A child that was never spawned lets the failure through.
        at(State::HandedOff)
            .go(State::Dashboard, confirmed)
            .unwrap();
        for facts in [
            Facts {
                interrupt_pending: true,
                ..Facts::default()
            },
            Facts {
                operation_returned: true,
                ..Facts::default()
            },
        ] {
            refused(State::Working, State::Exited, facts);
        }
        let both = Facts {
            operation_returned: true,
            interrupt_pending: true,
            ..Facts::default()
        };
        at(State::Working).go(State::Exited, both).unwrap();
        refused(State::HandedOff, State::Exited, both);
    }
}

#[cfg(any(test, kani))]
mod properties;
