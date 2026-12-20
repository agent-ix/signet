// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Shared safety oracle and input format for deterministic and libFuzzer campaigns.

use super::model::{
    Binding, Effect, Event, FileState, InputOrigin, Model, Phase, PolicyFile, Report, SecretAction,
    PLANS,
};

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub(super) struct History {
    pair: u8,
    candidate_ok: u8,
    reaped: u8,
    written: u8,
    imported: u8,
    dispatched: u8,
    scope_outstanding: bool,
    intent: bool,
    exact_files: u8,
    conflict_files: u8,
    exact_publication_observed: bool,
}

impl History {
    pub(super) fn check(&mut self, before: Model, event: Event, after: Model, effect: Effect) {
        let bit = 1 << before.recorded;
        self.check_scope(before, event, after, effect);
        self.check_policy(before, event, after, effect);
        match effect {
            Effect::Dispatched => {
                assert_eq!(before.phase, Phase::Bound);
                assert_eq!(event, Event::Spawn { qualified: true });
                assert_eq!(self.dispatched & bit, 0, "generation dispatched twice");
                self.dispatched |= bit;
            }
            Effect::SecretReply => match before.phase {
                Phase::Confirm => {
                    assert_eq!(
                        event,
                        Event::Input(InputOrigin::Current, SecretAction::Match)
                    );
                    self.pair |= bit;
                }
                Phase::Pin => assert_eq!(
                    event,
                    Event::Input(InputOrigin::Current, SecretAction::Enter)
                ),
                _ => panic!("secret reply outside a confirmed entry"),
            },
            Effect::ProtectedWrite => {
                assert_eq!(event, Event::Seal);
                assert_eq!(self.pair & self.candidate_ok & self.reaped & bit, bit);
                assert_eq!(self.written & bit, 0);
                assert!(after.sealed);
                self.written |= bit;
            }
            Effect::LocalImport => {
                assert_eq!(event, Event::Import { exact: true });
                assert_eq!(self.dispatched & bit, 0);
                self.imported |= bit;
            }
            Effect::RoleRecorded => {
                assert_eq!(
                    self.written & bit,
                    bit,
                    "role recorded without protected write"
                );
                assert!(before.sealed);
            }
            Effect::None | Effect::StopTree | Effect::PolicyWrite(_) | Effect::Registered => {}
        }
        if before.phase == Phase::Candidate && after.phase == Phase::Exiting {
            assert_eq!(self.pair & bit, bit);
            if event
                == Event::Frame(
                    Binding::Current,
                    Report::Candidate {
                        encrypted: true,
                        exact: true,
                    },
                )
            {
                self.candidate_ok |= bit;
            }
        }
        if after.phase == Phase::Checking && before.phase != Phase::Checking {
            assert_eq!(event, Event::Reap { success: true });
            self.reaped |= bit;
        }
        assert_eq!(before.plan, after.plan);
        assert_eq!(after.launched, self.dispatched);
        assert!(after.recorded <= after.plan.len());
        assert_eq!(
            after.recorded,
            before.recorded
                + u8::from(matches!(effect, Effect::RoleRecorded | Effect::LocalImport))
        );
        let recorded_mask = (1 << after.recorded) - 1;
        assert_eq!(
            (self.written | self.imported) & recorded_mask,
            recorded_mask
        );
        assert_eq!(after.checklist().0, after.recorded);
        if let Event::Input(origin, action) = event {
            if before.phase == Phase::Touch || origin != InputOrigin::Current {
                assert_eq!(after, before, "input accepted outside its capture epoch");
                assert_eq!(effect, Effect::None);
            }
            if before.phase == Phase::PinReady && action != SecretAction::Activate {
                assert_eq!(after, before, "PIN accepted before deliberate activation");
                assert_eq!(effect, Effect::None);
            }
        }
        self.check_recovery(before, event, after, effect, bit);
    }

    fn check_scope(&mut self, before: Model, event: Event, after: Model, effect: Effect) {
        assert_eq!(before.scope_outstanding(), self.scope_outstanding);
        if before.phase == Phase::Next
            && after.phase == Phase::Armed
            && event == (Event::Arm { qualified: true })
        {
            self.scope_outstanding = true;
        }
        if matches!(event, Event::Reap { .. }) {
            self.scope_outstanding = false;
        }
        assert_eq!(after.scope_outstanding(), self.scope_outstanding);
        if effect == Effect::StopTree {
            assert!(self.scope_outstanding);
            assert_eq!(after.phase, Phase::Stopping);
        }
        if before.phase == Phase::Stopping && !matches!(event, Event::Reap { .. }) {
            assert_eq!(
                after, before,
                "resumed or archived with an outstanding scope"
            );
        }
    }

    fn check_policy(&mut self, before: Model, event: Event, after: Model, effect: Effect) {
        if before.phase == Phase::Ready && after.phase == Phase::Publishing {
            assert_eq!(event, Event::Publish { fresh: true });
            self.intent = true;
        }
        if matches!(before.phase, Phase::Publishing | Phase::PublicationPaused)
            && event == (Event::ObservePolicy { exact: true })
            && self.intent
            && self.exact_files == 0b11
            && self.conflict_files == 0
        {
            self.exact_publication_observed = true;
            assert_eq!(effect, Effect::Registered);
        }
        if let Event::PolicyConflict(file) = event {
            if matches!(
                before.phase,
                Phase::Ready | Phase::Publishing | Phase::PublicationPaused
            ) {
                self.conflict_files |= 1 << file.index();
            }
        }
        if let Effect::PolicyWrite(file) = effect {
            assert!(self.intent);
            assert_eq!(event, Event::WritePolicy(file));
            assert_eq!(before.phase, Phase::Publishing);
            assert_eq!(self.conflict_files, 0);
            let bit = 1 << file.index();
            assert_eq!(self.exact_files & bit, 0, "rewrote an observed file");
            self.exact_files |= bit;
        }
        if before.phase == Phase::PublicationPaused && after.phase == Phase::Publishing {
            assert_eq!(event, Event::ResumePolicy { exact_intent: true });
            assert_eq!(effect, Effect::None);
        }
        if self.intent {
            assert_eq!(after.recorded, after.plan.len());
        }
        for (index, state) in after.policy_files.into_iter().enumerate() {
            let bit = 1 << index;
            let expected = if self.conflict_files & bit != 0 {
                FileState::Conflict
            } else if self.exact_files & bit != 0 {
                FileState::Exact
            } else {
                FileState::Missing
            };
            assert_eq!(state, expected);
        }
        assert_eq!(
            after.checklist().1,
            self.exact_publication_observed,
            "registration shown without a successful exact observation"
        );
    }

    fn check_recovery(&self, before: Model, event: Event, after: Model, effect: Effect, bit: u8) {
        let invalid_frame = matches!(
            event,
            Event::MalformedFrame | Event::Frame(Binding::StaleAttempt | Binding::WrongSequence, _)
        );
        let interrupted = matches!(
            event,
            Event::Cancel | Event::Timeout | Event::Crash | Event::PeerLost
        );
        if before.worker_running() && (invalid_frame || interrupted) {
            assert_eq!(after.phase, Phase::Stopping);
            assert_eq!(effect, Effect::StopTree);
        }
        if !before.worker_running() && (invalid_frame || matches!(event, Event::Frame(..))) {
            assert_eq!(
                after, before,
                "frame outside a live operation had an effect"
            );
        }
        if before.phase == Phase::Recovery && after.phase != Phase::Recovery {
            assert!(matches!(
                event,
                Event::Archive
                    | Event::Reconcile {
                        stopped: true,
                        exact: true
                    }
            ));
            if after.phase == Phase::Sealed {
                assert!(before.sealed);
                assert_eq!(self.written & bit, bit);
            }
        }
        if matches!(
            before.phase,
            Phase::Published | Phase::Archived | Phase::Dismissed
        ) {
            assert_eq!(after, before);
            assert_eq!(effect, Effect::None);
        }
    }
}

pub(super) fn apply(model: &mut Model, history: &mut History, event: Event) {
    let before = *model;
    let effect = model.step(event);
    history.check(before, event, *model, effect);
}

pub(super) fn run(bytes: &[u8]) -> Option<Model> {
    let (&plan, mut bytes) = bytes.split_first()?;
    let mut model = Model::new(PLANS[usize::from(plan) % PLANS.len()]);
    let mut history = History::default();
    let mut remaining = 128;
    while let Some((&code, rest)) = bytes.split_first() {
        if remaining == 0 {
            break;
        }
        remaining -= 1;
        bytes = rest;
        let event = if code == b'@' {
            if let [attempt, sequence, report, rest @ ..] = rest {
                bytes = rest;
                frame(*attempt, *sequence, *report, model.recorded)
            } else {
                bytes = &[];
                Event::MalformedFrame
            }
        } else {
            event(code)
        };
        apply(&mut model, &mut history, event);
    }
    Some(model)
}

fn frame(attempt: u8, sequence: u8, report: u8, current_role: u8) -> Event {
    let binding = if attempt != b'0' + current_role {
        Binding::StaleAttempt
    } else if sequence != b'+' {
        Binding::WrongSequence
    } else {
        Binding::Current
    };
    let report = match report {
        b'I' => Report::Pin,
        b'T' => Report::Touch,
        b'D' => Report::ProviderDone,
        b'K' => Report::Candidate {
            encrypted: true,
            exact: true,
        },
        b'k' => Report::Candidate {
            encrypted: false,
            exact: true,
        },
        b'U' => Report::Candidate {
            encrypted: true,
            exact: false,
        },
        b'u' => Report::Candidate {
            encrypted: false,
            exact: false,
        },
        _ => return Event::MalformedFrame,
    };
    Event::Frame(binding, report)
}

fn event(code: u8) -> Event {
    use Event::*;
    use InputOrigin::*;
    use PolicyFile::*;
    use SecretAction::*;
    match code {
        b'B' => Back,
        b'C' => ConfirmPlan { qualified: true },
        b'c' => ConfirmPlan { qualified: false },
        b'A' => Arm { qualified: true },
        b'a' => Arm { qualified: false },
        b'b' => Bind,
        b'S' => Spawn { qualified: true },
        b's' => Spawn { qualified: false },
        b'N' => Import { exact: true },
        b'n' => Import { exact: false },
        b'D' => Input(Current, Activate),
        b'E' => Input(Current, Enter),
        b'M' => Input(Current, Match),
        b'm' => Input(Current, Mismatch),
        b'e' => Input(Current, Empty),
        b'P' => Input(Current, Paste),
        b'Q' => Input(EarlierEpoch, Enter),
        b'q' => Input(EarlierEpoch, Activate),
        b'd' => Input(Repeat, Enter),
        b'f' => Input(Split, Enter),
        b'X' => Reap { success: true },
        b'x' => Reap { success: false },
        b'V' => Verify,
        b'G' => Seal,
        b'R' => Record,
        b'!' => Cancel,
        b't' => Timeout,
        b'L' => PeerLost,
        b'Z' => Crash,
        b'J' => Reconcile {
            stopped: true,
            exact: true,
        },
        b'j' => Reconcile {
            stopped: false,
            exact: true,
        },
        b'?' => Reconcile {
            stopped: true,
            exact: false,
        },
        b'H' => Reconcile {
            stopped: false,
            exact: false,
        },
        b'F' => Archive,
        b'Y' => Publish { fresh: true },
        b'y' => Publish { fresh: false },
        b'U' => ResumePolicy { exact_intent: true },
        b'u' => ResumePolicy {
            exact_intent: false,
        },
        b'W' => WritePolicy(AllowedSigners),
        b'w' => WritePolicy(Enrollment),
        b'O' => ObservePolicy { exact: true },
        b'o' => ObservePolicy { exact: false },
        b'#' => PolicyConflict(AllowedSigners),
        b'$' => PolicyConflict(Enrollment),
        _ => MalformedFrame,
    }
}

#[cfg(test)]
pub(super) fn alphabet() -> impl Iterator<Item = Event> {
    let controls = b"BCcAabSsNnDEMmePQqdfXxVGR!tLZJj?HFYyUuWwOo#$~";
    let reports = b"ITDKkUu".iter().copied().flat_map(|report| {
        [b"0+", b"1+", b"0-"]
            .into_iter()
            .map(move |prefix| frame(prefix[0], prefix[1], report, 0))
    });
    controls.iter().copied().map(event).chain(reports)
}
