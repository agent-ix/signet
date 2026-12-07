// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Creating a request file and importing it into a signing session.
mod common;
use common::{now, Fixture};
use ix_signet::identity::LocalPolicy;
use ix_signet::session::{self, SignStage, Stage};
use ix_signet::statement::{Profile, Request, Statement, StatementFields};
use ix_signet::{workflow, Error, ErrorCode, ErrorLayer};
use ix_trace_rs::trace;

fn kind(error: &Error) -> (ErrorCode, ErrorLayer) {
    (error.code, error.layer)
}
fn closed(fixture: &Fixture) -> Statement {
    Statement::try_from(StatementFields {
        issued_at: now() - 100,
        expires_at: Some(now() - 10),
        ..fixture.fields()
    })
    .unwrap()
}
fn request_of(statement: Statement) -> Request {
    Request::new(statement, Profile::FullV2).unwrap()
}

/// PM-050 and PM-052: creation writes one file and nothing else.
#[test]
#[trace("FR-004-AC-23", "FR-004-AC-15")]
fn creating_a_request_writes_only_its_file_and_refuses_a_closed_window() {
    let fixture = Fixture::new();
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("request.json");
    let statement = fixture.live();
    let request = workflow::create_request(statement, Profile::FullV2, &output).unwrap();
    assert_eq!(
        Request::decode(&std::fs::read(&output).unwrap()).unwrap(),
        request
    );
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    assert!(!fixture.root.exists());

    let late = directory.path().join("late.json");
    let refused = workflow::create_request(closed(&fixture), Profile::FullV2, &late).unwrap_err();
    assert_eq!(kind(&refused), (ErrorCode::Policy, ErrorLayer::Request));
    assert!(!late.exists());
    let refused = fixture.import(closed(&fixture)).map(drop).unwrap_err();
    assert_eq!(kind(&refused), (ErrorCode::Policy, ErrorLayer::Request));
    assert!(!fixture.root.exists());
}

/// PM-058.
#[test]
#[trace("FR-006-AC-9")]
fn an_output_that_cannot_be_created_fresh_refuses() {
    let fixture = Fixture::new();
    let directory = tempfile::tempdir().unwrap();
    let existing = directory.path().join("existing");
    std::fs::write(&existing, b"kept").unwrap();
    for output in [
        existing.clone(),
        directory.path().join("absent/request.json"),
    ] {
        let refused =
            workflow::create_request(fixture.live(), Profile::FullV2, &output).unwrap_err();
        assert_eq!(kind(&refused), (ErrorCode::Invalid, ErrorLayer::Output));
    }
    assert_eq!(std::fs::read(&existing).unwrap(), b"kept");
}

/// PM-059 and PM-054: one import claims the request; a second, also
/// concurrent, creates nothing.
#[test]
#[trace("FR-004-AC-12")]
fn one_request_has_one_signing_session() {
    let fixture = Fixture::new();
    let statement = fixture.live();
    let results: Vec<_> = std::thread::scope(|scope| {
        let imports: Vec<_> = (0..4)
            .map(|_| {
                let statement = statement.clone();
                let fixture = &fixture;
                scope.spawn(move || fixture.import(statement).map(|s| s.stage()))
            })
            .collect();
        imports.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    for result in results {
        match result {
            Ok(stage) => assert_eq!(stage, Stage::Sign(SignStage::NotStarted)),
            // A loser is stopped by the claim, or earlier by the held policy lock.
            Err(refused) => assert!(
                [
                    (ErrorCode::Interrupted, ErrorLayer::Session),
                    (ErrorCode::Locked, ErrorLayer::Policy)
                ]
                .contains(&kind(&refused)),
                "{refused:?}"
            ),
        }
    }
    let second = fixture.import(statement).map(drop).unwrap_err();
    assert_eq!(kind(&second), (ErrorCode::Interrupted, ErrorLayer::Session));
    assert_eq!(workflow::list(&fixture.root).unwrap().len(), 1);
}

/// PM-056: the claim of an archived session still holds its request.
#[test]
#[trace("FR-004-AC-12", "FR-004-AC-22")]
fn an_archived_session_keeps_its_request_claim() {
    let fixture = Fixture::new();
    let statement = fixture.live();
    let session = fixture.import(statement.clone()).unwrap();
    let id = session.record().session_id;
    drop(session);
    workflow::archive(&fixture.root, id).unwrap();
    let refused = fixture.import(statement).map(drop).unwrap_err();
    assert_eq!(
        kind(&refused),
        (ErrorCode::Interrupted, ErrorLayer::Session)
    );
    assert!(workflow::list(&fixture.root).unwrap().is_empty());
}

/// PM-140, PM-201 and PM-141.
#[test]
#[trace("FR-004-AC-13", "FR-015-AC-7", "FR-012-AC-1")]
fn import_needs_a_signer_policy_that_the_request_names_exactly() {
    let fixture = Fixture::new();
    let base = StatementFields {
        issued_at: now(),
        expires_at: Some(now() + 600),
        ..fixture.fields()
    };
    let mut other_key = base.signers.clone();
    other_key[0].fingerprint = format!("SHA256:{}A", "B".repeat(42));
    for fields in [
        StatementFields {
            principal: "someone-else".into(),
            ..base.clone()
        },
        StatementFields {
            signers: other_key,
            ..base.clone()
        },
    ] {
        let refused = fixture
            .import(Statement::try_from(fields).unwrap())
            .map(drop)
            .unwrap_err();
        assert_eq!(kind(&refused), (ErrorCode::Identity, ErrorLayer::Identity));
    }
    let directory = fixture.directory.path();
    let damaged = directory.join("damaged");
    session::private_dir(&damaged, ErrorLayer::Policy).unwrap();
    session::write_new(&damaged.join("enrollment.json"), b"{}", ErrorLayer::Policy).unwrap();
    for policy in [directory.join("absent"), damaged] {
        let refused = workflow::import_request(
            &fixture.root,
            &fixture.tool,
            &LocalPolicy::new(&policy),
            request_of(Statement::try_from(base.clone()).unwrap()),
        )
        .map(drop)
        .unwrap_err();
        assert_eq!(kind(&refused), (ErrorCode::Policy, ErrorLayer::Policy));
    }
    assert!(!fixture.root.exists(), "a refused import left state");
}
