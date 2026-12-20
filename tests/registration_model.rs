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
use model::{FileState, Model, Phase, PLANS};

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
            include_bytes!("registration/seeds/single"),
            (1, true),
            Phase::Published,
        ),
        (
            include_bytes!("registration/seeds/dual"),
            (2, true),
            Phase::Published,
        ),
        (
            include_bytes!("registration/seeds/native"),
            (2, true),
            Phase::Published,
        ),
        (
            include_bytes!("registration/seeds/unencrypted"),
            (0, false),
            Phase::Recovery,
        ),
        (
            include_bytes!("registration/seeds/stale"),
            (1, false),
            Phase::Recovery,
        ),
        (
            include_bytes!("registration/seeds/partial_policy"),
            (2, false),
            Phase::PublicationPaused,
        ),
        (
            include_bytes!("registration/seeds/truncated"),
            (0, false),
            Phase::Stopping,
        ),
        (
            include_bytes!("registration/seeds/observation_pending"),
            (1, false),
            Phase::PublicationPaused,
        ),
    ];
    for (bytes, checklist, phase) in seeds {
        let end = run(bytes).expect("nonempty seed starts with a plan");
        assert_eq!(end.checklist(), *checklist, "seed {bytes:?}");
        assert_eq!(end.phase, *phase, "seed {bytes:?}");
    }
}

/// Trace: ADR-008 RQ-272-2, RQ-272-4.
#[test]
fn touch_input_cannot_cross_focus_and_archive_waits_for_reap() {
    let awaiting_activation = run(b"1CAbSEM@0+T@0+IqE").unwrap();
    assert_eq!(awaiting_activation.phase, Phase::PinReady);

    let awaiting_pin = run(b"1CAbSEM@0+T@0+IDQdf").unwrap();
    assert_eq!(awaiting_pin.phase, Phase::Pin);
    let submitted_pin = run(b"1CAbSEM@0+T@0+IDQdfE").unwrap();
    assert_eq!(submitted_pin.phase, Phase::Device);

    let waiting = run(b"1CAbSEM@0+T!FJ").unwrap();
    assert_eq!(waiting.phase, Phase::Stopping);
    assert!(waiting.scope_outstanding());
    let archived = run(b"1CAbSEM@0+T!FJxF").unwrap();
    assert_eq!(archived.phase, Phase::Archived);
    assert!(!archived.scope_outstanding());

    let before_binding = run(b"1CAZFJ").unwrap();
    assert_eq!(before_binding.phase, Phase::Stopping);
    assert_eq!(before_binding.launched, 0);
    assert!(before_binding.scope_outstanding());
    let proven_empty = run(b"1CAZFJxF").unwrap();
    assert_eq!(proven_empty.phase, Phase::Archived);

    let pre_release = run(b"1CAbZFJ").unwrap();
    assert_eq!(pre_release.phase, Phase::Stopping);
    assert_eq!(pre_release.launched, 0);
    assert!(pre_release.scope_outstanding());
}

/// Trace: ADR-008 RQ-272-1, RQ-272-5.
#[test]
fn publication_recovery_observes_exact_files_and_requires_explicit_writes() {
    use FileState::*;

    let read_only = run(b"0CAbSEM@0+KXVGRYWZwO").unwrap();
    assert_eq!(read_only.phase, Phase::PublicationPaused);
    assert_eq!(read_only.policy_files, [Exact, Missing]);

    let ready_to_observe = run(b"0CAbSEM@0+KXVGRYWZwOUw").unwrap();
    assert_eq!(ready_to_observe.policy_files, [Exact, Exact]);
    assert_eq!(ready_to_observe.checklist(), (1, false));

    let observed_on_restart = run(b"0CAbSEM@0+KXVGRYWwZO").unwrap();
    assert_eq!(observed_on_restart.checklist(), (1, true));

    let conflicting = run(include_bytes!("registration/seeds/partial_policy")).unwrap();
    assert_eq!(conflicting.policy_files, [Exact, Conflict]);
    assert_eq!(conflicting.checklist(), (2, false));
}
