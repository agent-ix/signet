// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Independent specification of the allowed destinations. Do not consult the
//! implementation's transition table or its guard predicates here.
use super::{Facts, Machine, State};
use ix_trace_rs::trace;
use State::*;

const STATES: [State; 7] = [
    Dashboard, Choosing, Entering, Confirming, Working, HandedOff, Exited,
];

fn facts(bits: u8) -> Facts {
    Facts {
        operation_offered: bits & 1 != 0,
        input_present: bits & 2 != 0,
        operator_confirmed: bits & 4 != 0,
        child_requires_terminal: bits & 8 != 0,
        child_spawned: bits & 16 != 0,
        child_reaped: bits & 32 != 0,
        operation_returned: bits & 64 != 0,
        interrupt_pending: bits & 128 != 0,
    }
}

fn permits(from: State, to: State, f: Facts) -> bool {
    match from {
        Dashboard => match to {
            Dashboard | Entering | Exited => true,
            Choosing | Working => f.operation_offered,
            Confirming | HandedOff => false,
        },
        Choosing => match to {
            Working => f.input_present,
            HandedOff => false,
            Dashboard | Choosing | Entering | Confirming | Exited => true,
        },
        Entering => match to {
            Choosing | Working => f.input_present,
            HandedOff => false,
            Dashboard | Entering | Confirming | Exited => true,
        },
        Confirming => match to {
            Working => f.operator_confirmed && f.operation_offered,
            HandedOff => f.operator_confirmed && f.child_requires_terminal,
            Dashboard | Exited => true,
            Choosing | Entering | Confirming => false,
        },
        Working => match to {
            HandedOff => f.operator_confirmed && f.child_requires_terminal,
            Exited => f.interrupt_pending && f.operation_returned,
            Working => false,
            Dashboard | Choosing | Entering | Confirming => true,
        },
        HandedOff => match to {
            Dashboard => !f.child_spawned || f.child_reaped,
            Choosing | Working => f.child_reaped,
            Entering | Confirming | HandedOff | Exited => false,
        },
        Exited => false,
    }
}

#[cfg(test)]
#[test]
#[trace("FR-007-AC-3", "FR-007-AC-7", "FR-007-AC-10", "FR-007-AC-13")]
fn all_state_pairs_and_guard_valuations_match_the_contract() {
    use crate::{ErrorCode, ErrorLayer};
    for from in STATES {
        for to in STATES {
            for bits in 0..=u8::MAX {
                let f = facts(bits);
                let mut machine = Machine { state: from };
                let result = machine.go(to, f);
                let allowed = permits(from, to, f);
                assert_eq!(result.is_ok(), allowed, "{from:?} -> {to:?}, {f:?}");
                if let Err(error) = result {
                    assert_eq!(
                        (error.code, error.layer),
                        (ErrorCode::Terminal, ErrorLayer::Terminal)
                    );
                }
                assert_eq!(machine.state(), if allowed { to } else { from });
            }
        }
    }
}

/// Symbolic one-step induction over all states, destinations and guard inputs.
/// The unwind bound includes the final iterator check after all 30 edges.
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(32)]
#[trace("FR-007-AC-3", "FR-007-AC-7", "FR-007-AC-10", "FR-007-AC-13")]
fn terminal_step_is_exact_and_refusals_are_atomic() {
    let i: usize = kani::any();
    let j: usize = kani::any();
    kani::assume(i < STATES.len() && j < STATES.len());
    let (from, to) = (STATES[i], STATES[j]);
    let f = facts(kani::any());
    let mut machine = Machine { state: from };
    let allowed = permits(from, to, f);
    // Exclude destruction of the diagnostic's heap-backed context map from
    // this one-step proof. The ordinary test also checks the diagnostic.
    let outcome = std::mem::ManuallyDrop::new(machine.go(to, f));
    assert!(outcome.is_ok() == allowed);
    assert!(machine.state() == if allowed { to } else { from });
}

/// A live child retains exclusive ownership regardless of the destination and
/// all unrelated facts. After reaping, a fresh step can resume or report failure.
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(32)]
#[trace("FR-007-AC-3", "FR-007-AC-13")]
fn terminal_live_child_cannot_be_displaced() {
    let mut machine = Machine { state: HandedOff };
    let mut f = facts(kani::any());
    f.child_spawned = true;
    f.child_reaped = false;
    let index: usize = kani::any();
    kani::assume(index < STATES.len());
    let denied = std::mem::ManuallyDrop::new(machine.go(STATES[index], f));
    assert!(denied.is_err());
    assert!(machine.state() == HandedOff);

    f.child_reaped = true;
    let resume = if kani::any() {
        Working
    } else if kani::any() {
        Choosing
    } else {
        Dashboard
    };
    let restored = std::mem::ManuallyDrop::new(machine.go(resume, f));
    assert!(restored.is_ok());
    assert!(machine.state() == resume);
}
