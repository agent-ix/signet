// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Finite reference model for ADR-008. It has no product, secret or I/O dependency.

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Route {
    Software,
    Fido,
    NativeImport,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Plan {
    pub(super) primary: Route,
    pub(super) companion: bool,
}

pub(super) const PLANS: [Plan; 4] = [
    Plan {
        primary: Route::Software,
        companion: false,
    },
    Plan {
        primary: Route::Fido,
        companion: false,
    },
    Plan {
        primary: Route::Fido,
        companion: true,
    },
    Plan {
        primary: Route::NativeImport,
        companion: true,
    },
];

impl Plan {
    pub(super) const fn len(self) -> u8 {
        if self.companion {
            2
        } else {
            1
        }
    }

    fn route(self, index: u8) -> Route {
        if self.companion && index == 0 {
            Route::Software
        } else {
            self.primary
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Phase {
    Draft,
    Dismissed,
    Next,
    Armed,
    Bound,
    First,
    Confirm,
    Device,
    PinReady,
    Pin,
    Touch,
    Candidate,
    Exiting,
    Checking,
    Verified,
    Sealed,
    Stopping,
    Recovery,
    Ready,
    Publishing,
    PublicationPaused,
    Published,
    Archived,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SecretAction {
    Activate,
    Enter,
    Match,
    Mismatch,
    Empty,
    Paste,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum InputOrigin {
    Current,
    EarlierEpoch,
    Repeat,
    Split,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PolicyFile {
    AllowedSigners,
    Enrollment,
}

impl PolicyFile {
    pub(super) const fn index(self) -> usize {
        match self {
            Self::AllowedSigners => 0,
            Self::Enrollment => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum FileState {
    Missing,
    Exact,
    Conflict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Report {
    Pin,
    Touch,
    ProviderDone,
    Candidate { encrypted: bool, exact: bool },
}

// Three abstract values for binding inputs are enough: current, stale and malformed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Binding {
    Current,
    StaleAttempt,
    WrongSequence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Event {
    Back,
    ConfirmPlan { qualified: bool },
    Arm { qualified: bool },
    Bind,
    Spawn { qualified: bool },
    Import { exact: bool },
    Input(InputOrigin, SecretAction),
    Frame(Binding, Report),
    MalformedFrame,
    Reap { success: bool },
    Verify,
    Seal,
    Record,
    Cancel,
    Timeout,
    PeerLost,
    Crash,
    Reconcile { stopped: bool, exact: bool },
    Archive,
    Publish { fresh: bool },
    ResumePolicy { exact_intent: bool },
    WritePolicy(PolicyFile),
    ObservePolicy { exact: bool },
    PolicyConflict(PolicyFile),
}

// These outputs are observable obligations of a transition, not actual I/O.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum Effect {
    #[default]
    None,
    Dispatched,
    SecretReply,
    StopTree,
    ProtectedWrite,
    LocalImport,
    RoleRecorded,
    PolicyWrite(PolicyFile),
    Registered,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Model {
    pub(super) plan: Plan,
    pub(super) phase: Phase,
    pub(super) recorded: u8,
    pub(super) launched: u8,
    pub(super) sealed: bool,
    pub(super) policy_files: [FileState; 2],
    pair: bool,
    pin_requested: bool,
    touched: bool,
    candidate: Option<(bool, bool)>,
}

impl Model {
    pub(super) fn new(plan: Plan) -> Self {
        Self {
            plan,
            phase: Phase::Draft,
            recorded: 0,
            launched: 0,
            sealed: false,
            policy_files: [FileState::Missing; 2],
            pair: false,
            pin_requested: false,
            touched: false,
            candidate: None,
        }
    }

    pub(super) fn checklist(self) -> (u8, bool) {
        (self.recorded, self.phase == Phase::Published)
    }

    pub(super) fn worker_running(self) -> bool {
        matches!(
            self.phase,
            Phase::First
                | Phase::Confirm
                | Phase::Device
                | Phase::PinReady
                | Phase::Pin
                | Phase::Touch
                | Phase::Candidate
                | Phase::Exiting
        )
    }

    pub(super) fn scope_outstanding(self) -> bool {
        self.worker_running() || matches!(self.phase, Phase::Armed | Phase::Bound | Phase::Stopping)
    }

    fn clear_attempt(&mut self) {
        self.pair = false;
        self.pin_requested = false;
        self.touched = false;
        self.candidate = None;
    }

    fn stop(&mut self) -> Effect {
        let outstanding = self.scope_outstanding();
        self.clear_attempt();
        if outstanding {
            self.phase = Phase::Stopping;
            Effect::StopTree
        } else {
            self.phase = Phase::Recovery;
            Effect::None
        }
    }

    fn input(&mut self, origin: InputOrigin, action: SecretAction) -> Effect {
        if origin != InputOrigin::Current {
            return Effect::None;
        }
        use SecretAction::*;
        match (self.phase, action) {
            (Phase::First, Enter) => self.phase = Phase::Confirm,
            (Phase::Confirm, Mismatch | Empty) => self.phase = Phase::First,
            (Phase::Confirm, Match) => {
                self.pair = true;
                self.phase = if self.plan.route(self.recorded) == Route::Fido {
                    Phase::Device
                } else {
                    Phase::Candidate
                };
                return Effect::SecretReply;
            }
            (Phase::Pin, Enter) => {
                self.phase = Phase::Device;
                return Effect::SecretReply;
            }
            (Phase::PinReady, Activate) => self.phase = Phase::Pin,
            _ => {}
        }
        Effect::None
    }

    fn frame(&mut self, binding: Binding, report: Report) -> Effect {
        if !self.worker_running() {
            return Effect::None;
        }
        match (binding, self.phase, report) {
            (Binding::Current, Phase::Device | Phase::Touch, Report::Pin)
                if !self.pin_requested =>
            {
                self.pin_requested = true;
                self.touched = false;
                self.phase = Phase::PinReady;
            }
            (Binding::Current, Phase::Device, Report::Touch) if !self.touched => {
                self.touched = true;
                self.phase = Phase::Touch;
            }
            (Binding::Current, Phase::Device | Phase::Touch, Report::ProviderDone) => {
                self.phase = Phase::Candidate;
            }
            (Binding::Current, Phase::Candidate, Report::Candidate { encrypted, exact }) => {
                self.candidate = Some((encrypted, exact));
                self.phase = Phase::Exiting;
            }
            _ => return self.stop(),
        }
        Effect::None
    }

    pub(super) fn step(&mut self, event: Event) -> Effect {
        use Event::*;
        match (self.phase, event) {
            (Phase::Draft, ConfirmPlan { qualified: true }) => self.phase = Phase::Next,
            (Phase::Draft, Back) => self.phase = Phase::Dismissed,
            (Phase::Next, Arm { qualified: true })
                if self.plan.route(self.recorded) != Route::NativeImport =>
            {
                self.phase = Phase::Armed;
            }
            (Phase::Armed, Bind) => self.phase = Phase::Bound,
            (Phase::Bound, Spawn { qualified: true }) => {
                self.launched |= 1 << self.recorded;
                self.phase = Phase::First;
                return Effect::Dispatched;
            }
            (Phase::Armed | Phase::Bound, Spawn { qualified: false }) => return self.stop(),
            (Phase::Next, Import { exact: true })
                if self.plan.route(self.recorded) == Route::NativeImport =>
            {
                // The existing exact import jointly records the role and ready state.
                self.recorded += 1;
                self.phase = Phase::Ready;
                return Effect::LocalImport;
            }
            (_, Input(origin, input)) => return self.input(origin, input),
            (_, Frame(binding, report)) => return self.frame(binding, report),
            (_, MalformedFrame) if self.worker_running() => return self.stop(),
            (Phase::Exiting, Reap { success: true }) => self.phase = Phase::Checking,
            (_, Reap { .. }) if self.scope_outstanding() => {
                self.clear_attempt();
                self.phase = Phase::Recovery;
            }
            (Phase::Checking, Verify) if self.pair && self.candidate == Some((true, true)) => {
                self.clear_attempt();
                self.phase = Phase::Verified;
            }
            (Phase::Checking, Verify) => return self.stop(),
            (Phase::Verified, Seal) => {
                self.sealed = true;
                self.phase = Phase::Sealed;
                return Effect::ProtectedWrite;
            }
            (Phase::Sealed, Record) => {
                self.sealed = false;
                self.recorded += 1;
                self.phase = if self.recorded == self.plan.len() {
                    Phase::Ready
                } else {
                    Phase::Next
                };
                return Effect::RoleRecorded;
            }
            (
                Phase::Armed | Phase::Checking | Phase::Verified | Phase::Sealed,
                Cancel | Timeout | PeerLost | Crash,
            ) => return self.stop(),
            (_, Cancel | Timeout | PeerLost | Crash) if self.scope_outstanding() => {
                return self.stop()
            }
            (
                Phase::Recovery,
                Reconcile {
                    stopped: true,
                    exact: true,
                },
            ) if self.sealed => {
                self.phase = Phase::Sealed;
            }
            (Phase::Recovery, Archive) => self.phase = Phase::Archived,
            (Phase::Ready | Phase::Publishing | Phase::PublicationPaused, _) => {
                return self.policy(event)
            }
            _ => {}
        }
        Effect::None
    }

    fn policy(&mut self, event: Event) -> Effect {
        use Event::*;
        use FileState::*;
        let conflict = self.policy_files.contains(&Conflict);
        match (self.phase, event) {
            (Phase::Ready, Publish { fresh: true }) if self.policy_files == [Missing; 2] => {
                self.phase = Phase::Publishing;
            }
            (Phase::Publishing, Cancel | Timeout | PeerLost | Crash) => {
                self.phase = Phase::PublicationPaused;
            }
            (Phase::PublicationPaused, ResumePolicy { exact_intent: true }) if !conflict => {
                self.phase = Phase::Publishing;
            }
            (_, PolicyConflict(file)) => self.policy_files[file.index()] = Conflict,
            (Phase::Publishing, WritePolicy(file))
                if !conflict && self.policy_files[file.index()] == Missing =>
            {
                self.policy_files[file.index()] = Exact;
                return Effect::PolicyWrite(file);
            }
            (Phase::Publishing | Phase::PublicationPaused, ObservePolicy { exact: true })
                if self.policy_files == [Exact; 2] =>
            {
                self.phase = Phase::Published;
                return Effect::Registered;
            }
            _ => {}
        }
        Effect::None
    }
}
