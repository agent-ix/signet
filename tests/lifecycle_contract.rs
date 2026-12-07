// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Both transition tables against their machine documents, and the offered
//! operations against the session contract's table.
use ix_signet::session::{
    enroll_next, next_action, offered, sign_next, EnrollEvent, EnrollStage, Operation, SignEvent,
    SignStage, Stage,
};
use ix_trace_rs::trace;
use std::collections::BTreeSet;

const SIGNING: &str = include_str!("../spec/objects/signet-signing-machine.md");
const ENROLLMENT: &str = include_str!("../spec/objects/signet-enrollment-machine.md");
const CONTRACT: &str = include_str!("../spec/objects/signet-session-contract.md");

/// The cells of each row of the table following `heading`.
fn table<'a>(document: &'a str, heading: &str) -> Vec<Vec<&'a str>> {
    let section = document.split(heading).nth(1).expect(heading);
    section
        .lines()
        .skip_while(|line| !line.starts_with('|'))
        .take_while(|line| line.starts_with('|'))
        .skip(2)
        .map(|line| line.trim_matches('|').split('|').map(str::trim).collect())
        .collect()
}
/// `(from, trigger, guard, to)` of every declared transition.
fn declared(document: &str) -> BTreeSet<(&str, &str, &str, &str)> {
    table(document, "## Transitions")
        .into_iter()
        .map(|row| (row[0], row[2], row[3], row[1]))
        .collect()
}

/// PM-115: every (state, event) pair follows the document, and no other pair
/// is declared.
#[test]
#[trace("FR-004-AC-7", "FR-013-AC-5", "FR-004-AC-21", "FR-004-AC-24")]
fn the_signing_table_is_the_documents() {
    use SignEvent as E;
    let events = [
        (E::Begin, "begin", ""),
        (
            E::ChildNotSpawned { first: true },
            "child_not_spawned",
            "First",
        ),
        (
            E::ChildNotSpawned { first: false },
            "child_not_spawned",
            "Later",
        ),
        (E::ChildSuccess, "child_success", ""),
        (E::ChildFailure, "child_failure", ""),
        (E::Interrupted, "interrupted", ""),
        (E::SignatureAbsent, "signature_absent", ""),
        (E::StepVerified, "step_verified", ""),
        (E::SignatureVerified, "signature_verified", ""),
        (E::SignatureRejected, "signature_rejected", ""),
        (E::Retry { first: true }, "retry", "First"),
        (E::Retry { first: false }, "retry", "Later"),
    ];
    let declared = declared(SIGNING);
    let mut reached = 0;
    for &from in SignStage::ALL {
        for (event, trigger, step) in events {
            let expected = declared.iter().find(|(state, name, guard, _)| {
                *state == from.as_str() && *name == trigger && guard.starts_with(step)
            });
            let actual = sign_next(from, event).ok().map(SignStage::as_str);
            assert_eq!(actual, expected.map(|row| row.3), "{from:?} {event:?}");
            reached += usize::from(expected.is_some());
        }
    }
    // Begin and verification rows serve both step positions through one guard.
    assert!(reached >= declared.len(), "a declared row is never reached");
}

#[test]
#[trace("FR-004-AC-7", "FR-013-AC-5", "FR-004-AC-25", "FR-005-AC-16")]
fn the_enrollment_table_is_the_documents() {
    use EnrollEvent as E;
    let events = [
        (E::Begin, "begin", ""),
        (E::IdentityImported, "identity_imported", ""),
        (
            E::ChildNotSpawned { first: true },
            "child_not_spawned",
            "First",
        ),
        (
            E::ChildNotSpawned { first: false },
            "child_not_spawned",
            "Later",
        ),
        (E::ChildSuccess, "child_success", ""),
        (E::ChildFailure, "child_failure", ""),
        (E::Interrupted, "interrupted", ""),
        (E::IdentityAbsent, "identity_absent", ""),
        (E::StepIdentityObserved, "step_identity_observed", ""),
        (E::IdentityObserved, "identity_observed", ""),
        (E::BeginPublish, "begin_publish", ""),
        (E::PublishIncomplete, "publish_incomplete", ""),
        (E::PublishComplete, "publish_complete", ""),
    ];
    let declared = declared(ENROLLMENT);
    let mut reached = 0;
    for &from in EnrollStage::ALL {
        for (event, trigger, step) in events {
            let expected = declared.iter().find(|(state, name, guard, _)| {
                *state == from.as_str() && *name == trigger && guard.starts_with(step)
            });
            let actual = enroll_next(from, event).ok().map(EnrollStage::as_str);
            assert_eq!(actual, expected.map(|row| row.3), "{from:?} {event:?}");
            reached += usize::from(expected.is_some());
        }
    }
    assert!(reached >= declared.len(), "a declared row is never reached");
}

/// PM-117: the offered operations of every saved state are the contract's, and
/// every state has a next action.
#[test]
#[trace("FR-012-AC-1", "FR-012-AC-3", "FR-012-AC-5")]
fn offered_operations_are_the_session_contracts() {
    let columns = [
        Operation::Sign,
        Operation::GenerateOrImport,
        Operation::Reconcile,
        Operation::Publish,
        Operation::Report,
        Operation::Response,
        Operation::Evidence,
        Operation::Retry,
        Operation::Archive,
    ];
    let rows = table(CONTRACT, "## Offered Operations");
    let stages = SignStage::ALL
        .iter()
        .map(|&stage| Stage::Sign(stage))
        .chain(EnrollStage::ALL.iter().map(|&stage| Stage::Enroll(stage)));
    for stage in stages {
        let (kind, name) = match stage {
            Stage::Sign(_) => ("sign", stage.as_str()),
            Stage::Enroll(
                EnrollStage::ObservedSuccess
                | EnrollStage::ObservedFailure
                | EnrollStage::UnknownInteraction,
            ) => ("enroll", "observed or unknown"),
            Stage::Enroll(_) => ("enroll", stage.as_str()),
        };
        let row = rows
            .iter()
            .find(|row| {
                row[0]
                    .strip_prefix(&format!("{kind}, "))
                    .is_some_and(|states| states == name || states.split(" or ").any(|s| s == name))
            })
            .unwrap_or_else(|| panic!("no row for {stage:?}"));
        let expected: Vec<_> = columns
            .iter()
            .zip(&row[1..])
            .filter(|(_, cell)| **cell == "offered")
            .map(|(operation, _)| *operation)
            .collect();
        let actual: Vec<_> = columns
            .iter()
            .copied()
            .filter(|operation| offered(Some(stage)).contains(operation))
            .collect();
        assert_eq!(actual, expected, "{stage:?}");
        assert!(!next_action(Some(stage)).is_empty());
    }
    assert_eq!(offered(None), [Operation::Archive]);
}
