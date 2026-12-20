// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Executable properties for the proposed registration state machine in ADR-008.

#![forbid(unsafe_code)]

use std::collections::{HashSet, VecDeque};

#[path = "registration/campaign.rs"]
mod campaign;
#[path = "registration/model.rs"]
mod model;

use campaign::{alphabet, apply, run, History};
use model::{Model, Phase, PLANS};

/// Trace: ADR-008 RQ-272-1, RQ-272-2, RQ-272-3, RQ-272-4, RQ-272-5.
#[test]
fn complete_finite_graph_satisfies_safety_and_reaches_publication() {
    let alphabet: Vec<_> = alphabet().collect();
    for plan in PLANS {
        let initial = (Model::new(plan), History::default());
        let mut pending = VecDeque::from([initial]);
        let mut seen = HashSet::from([initial]);
        let mut edges = 0;
        while let Some((model, history)) = pending.pop_front() {
            for &event in &alphabet {
                let (mut successor, mut witness) = (model, history);
                apply(&mut successor, &mut witness, event);
                if seen.insert((successor, witness)) {
                    pending.push_back((successor, witness));
                }
                edges += 1;
            }
        }
        for phase in [Phase::Recovery, Phase::Publishing, Phase::Published] {
            assert!(
                seen.iter().any(|(model, _)| model.phase == phase),
                "{plan:?}: missing {phase:?}"
            );
        }
        println!(
            "{plan:?}: {} reachable audited states, {edges} transitions",
            seen.len()
        );
    }
}

/// Trace: ADR-008 RQ-272-1, RQ-272-2, RQ-272-3, RQ-272-4, RQ-272-5.
#[test]
fn replay_fuzz_seeds_has_expected_outcomes() {
    let seeds: &[(&[u8], (u8, bool), Phase)] = &[
        (
            include_bytes!("../fuzz/corpus/registration/single"),
            (1, true),
            Phase::Published,
        ),
        (
            include_bytes!("../fuzz/corpus/registration/dual"),
            (2, true),
            Phase::Published,
        ),
        (
            include_bytes!("../fuzz/corpus/registration/native"),
            (2, true),
            Phase::Published,
        ),
        (
            include_bytes!("../fuzz/corpus/registration/unencrypted"),
            (0, false),
            Phase::Recovery,
        ),
        (
            include_bytes!("../fuzz/corpus/registration/stale"),
            (1, false),
            Phase::Recovery,
        ),
        (
            include_bytes!("../fuzz/corpus/registration/partial_policy"),
            (2, false),
            Phase::Publishing,
        ),
        (
            include_bytes!("../fuzz/corpus/registration/truncated"),
            (0, false),
            Phase::Recovery,
        ),
    ];
    for (bytes, checklist, phase) in seeds {
        let end = run(bytes).expect("nonempty seed starts with a plan");
        assert_eq!(end.checklist(), *checklist, "seed {bytes:?}");
        assert_eq!(end.phase, *phase, "seed {bytes:?}");
    }
}
