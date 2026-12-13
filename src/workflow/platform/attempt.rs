// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Executable qualification model for FR-018-AC-17. The durable signing machine
//! owns all real tickets. This model exercises the callback protocol in isolation.
use ix_trace_rs::{implements, trace};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Ord, PartialOrd)]
enum State {
    Preparing,
    Pending,
    Checking,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Ord, PartialOrd)]
enum Event {
    Dispatch,
    Receive,
    Refuse,
    Complete,
    Reject,
    Abandon,
}

use Event::*;
use State::*;

const STATES: [State; 4] = [Preparing, Pending, Checking, Closed];
const EVENTS: [Event; 6] = [Dispatch, Receive, Refuse, Complete, Reject, Abandon];

struct Facts {
    begin_saved: bool,
    selection_current: bool,
    companion_verified: bool,
    live: bool,
    reply_bound: bool,
    verification_passed: bool,
    verification_finished: bool,
    refusal_certain: bool,
}

impl From<u8> for Facts {
    fn from(bits: u8) -> Self {
        Self {
            begin_saved: bits & 1 != 0,
            selection_current: bits & 2 != 0,
            companion_verified: bits & 4 != 0,
            live: bits & 8 != 0,
            reply_bound: bits & 16 != 0,
            verification_passed: bits & 32 != 0,
            verification_finished: bits & 64 != 0,
            refusal_certain: bits & 128 != 0,
        }
    }
}

struct Attempt(State);

impl Attempt {
    /// Only an accepted event may produce its effect. There is no reset event.
    #[implements("FR-018-AC-17")]
    fn apply(&mut self, event: Event, f: &Facts) -> Option<Event> {
        let current = f.begin_saved && f.selection_current && f.live;
        let admitted = current && f.companion_verified;
        let candidate = admitted && f.reply_bound && !f.refusal_certain;
        let finished = candidate && f.verification_finished;
        self.0 = match (self.0, event) {
            (Preparing, Dispatch) if admitted => Pending,
            (Pending, Receive) if candidate => Checking,
            (Pending, Refuse) if current && f.refusal_certain && !f.reply_bound => Closed,
            (Checking, Complete) if finished && f.verification_passed => Closed,
            (Checking, Reject) if finished && !f.verification_passed => Closed,
            (Preparing | Pending | Checking, Abandon) => Closed,
            _ => return None,
        };
        Some(event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOCUMENT: &str = include_str!("../../../spec/objects/signet-platform-attempt-machine.md");

    // The spec uses a conjunction of Boolean properties, optionally negated.
    // Reject any other grammar so a new guard cannot be silently overlooked.
    fn holds(guard: &str, facts: &Facts) -> bool {
        if guard.is_empty() {
            return true;
        }
        let header = format!("### {guard}\n\n```quire\n");
        let body = DOCUMENT
            .split_once(&header)
            .unwrap()
            .1
            .split_once("\n```")
            .unwrap()
            .0;
        body.split(" and ").all(|term| {
            let name = term.strip_prefix("not ").unwrap_or(term);
            let value = match name {
                "self.begin_saved" => facts.begin_saved,
                "self.selection_current" => facts.selection_current,
                "self.companion_verified" => facts.companion_verified,
                "self.live" => facts.live,
                "self.reply_bound" => facts.reply_bound,
                "self.verification_passed" => facts.verification_passed,
                "self.verification_finished" => facts.verification_finished,
                "self.refusal_certain" => facts.refusal_certain,
                _ => panic!("unknown platform guard term {name}"),
            };
            value != term.starts_with("not ")
        })
    }

    #[test]
    #[trace("FR-018-AC-17")]
    fn every_effect_and_refusal_agrees_with_the_spec() {
        let table = DOCUMENT.split_once("## Transitions\n").unwrap().1;
        let mut rows = std::collections::BTreeMap::new();
        for line in table.lines().filter(|line| line.starts_with('|')).skip(2) {
            let cells: Vec<_> = line.split('|').map(str::trim).collect();
            let state = |name| {
                STATES
                    .into_iter()
                    .find(|s| format!("{s:?}").eq_ignore_ascii_case(name))
                    .unwrap()
            };
            let event = EVENTS
                .into_iter()
                .find(|e| format!("{e:?}").eq_ignore_ascii_case(cells[3]))
                .unwrap();
            let key = (state(cells[1]), event);
            assert!(rows.insert(key, (state(cells[2]), cells[4])).is_none());
        }
        assert_eq!(rows.len(), 8);
        for from in STATES {
            for event in EVENTS {
                for bits in 0..=u8::MAX {
                    let facts = Facts::from(bits);
                    let expected = rows
                        .get(&(from, event))
                        .filter(|(_, guard)| holds(guard, &facts));
                    let mut attempt = Attempt(from);
                    let effect = attempt.apply(event, &facts);
                    assert_eq!(
                        (attempt.0, effect),
                        (expected.map_or(from, |r| r.0), expected.map(|_| event)),
                        "{from:?} {event:?} {bits:08b}"
                    );
                }
            }
        }
    }
}

#[cfg(kani)]
#[kani::proof]
#[trace("FR-018-AC-17")]
fn dispatch_is_guarded_and_irreversible() {
    let i: usize = kani::any();
    let j: usize = kani::any();
    kani::assume(i < STATES.len() && j < EVENTS.len());
    let from = STATES[i];
    let mut attempt = Attempt(from);
    let facts = Facts::from(kani::any::<u8>());
    let effect = attempt.apply(EVENTS[j], &facts);
    if from == Closed || effect.is_none() {
        assert!(effect.is_none() && attempt.0 == from);
    }
    if from != Preparing {
        assert!(attempt.0 != Preparing);
    }
    if effect == Some(Dispatch) {
        assert!(from == Preparing && attempt.0 == Pending);
        assert!(
            facts.live && facts.selection_current && facts.begin_saved && facts.companion_verified
        );
    }
    if effect == Some(Complete) {
        assert!(from == Checking && attempt.0 == Closed);
        assert!(facts.reply_bound && facts.verification_finished && facts.verification_passed);
        assert!(
            facts.live && facts.selection_current && facts.begin_saved && facts.companion_verified
        );
        assert!(!facts.refusal_certain);
    }
}
