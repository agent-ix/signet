// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Listing and archiving saved sessions.
mod common;
use common::Fixture;
use ix_signet::session::{self, Operation, OperatorAction, Session, SignStage, Stage};
use ix_signet::{workflow, Error, ErrorCode, ErrorLayer};
use ix_trace_rs::trace;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn kind(error: &Error) -> (ErrorCode, ErrorLayer) {
    (error.code, error.layer)
}
/// Every file below `directory` with its bytes.
fn contents(directory: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    let mut pending = vec![directory.to_owned()];
    while let Some(next) = pending.pop() {
        for entry in std::fs::read_dir(next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let bytes = std::fs::read(&path).unwrap_or_default();
                found.insert(path.strip_prefix(directory).unwrap().to_owned(), bytes);
            }
        }
    }
    found
}

/// PM-112 and PM-113: one broken session never hides the others, and listing
/// writes nothing.
#[test]
#[trace("FR-006-AC-6", "FR-004-AC-6", "FR-012-AC-5", "FR-013-AC-6")]
fn every_session_is_listed_on_its_own() {
    let fixture = Fixture::new();
    let id = |session: Session| session.record().session_id;
    let good = id(fixture.signed());
    let corrupt = id(fixture.request());
    let missing = id(fixture.request());
    let oversized = id(fixture.request());
    let linked = id(fixture.request());
    let busy = fixture.request();
    let record = |id: uuid::Uuid| fixture.root.join(id.to_string()).join("session.json");
    std::fs::write(record(corrupt), b"{").unwrap();
    std::fs::remove_file(record(missing)).unwrap();
    std::fs::write(record(oversized), vec![b' '; 2 << 20]).unwrap();
    std::fs::remove_file(record(linked)).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(record(good), record(linked)).unwrap();
    let before = contents(&fixture.root);
    let entries = workflow::list(&fixture.root).unwrap();
    assert_eq!(entries.len(), 6);
    for entry in entries {
        let refusal = entry.refusal.map(|r| (r.code, r.layer));
        if entry.session_id == good {
            assert_eq!(
                entry.summary.unwrap().stage,
                Stage::Sign(SignStage::Verified)
            );
        } else if entry.session_id == busy.record().session_id {
            assert_eq!(refusal, Some(("locked", "session")));
        } else {
            assert!(entry.summary.is_none());
            assert_eq!(refusal, Some(("artifact", "session")));
        }
    }
    assert_eq!(contents(&fixture.root), before);
    // An unreadable session offers archive only, and archive takes it.
    for broken in [corrupt, missing, oversized, linked] {
        for (operation, admission) in workflow::offered_operations(&fixture.root, broken) {
            assert_eq!(admission.is_ok(), operation == Operation::Archive);
        }
        workflow::archive(&fixture.root, broken).unwrap();
    }
    assert_eq!(workflow::list(&fixture.root).unwrap().len(), 2);
}

/// PM-109 and PM-110.
#[test]
#[trace("FR-004-AC-22", "FR-012-AC-5")]
fn archive_moves_a_whole_session_and_refuses_a_live_or_awaiting_one() {
    let fixture = Fixture::new();
    let signed = fixture.signed();
    let id = signed.record().session_id;
    let locked = workflow::archive(&fixture.root, id).unwrap_err();
    assert_eq!(kind(&locked), (ErrorCode::Locked, ErrorLayer::Session));
    let directory = signed.directory().to_owned();
    drop(signed);
    let before = contents(&directory);
    let claims = std::fs::read_dir(&fixture.root).unwrap().count();
    let archived = workflow::archive(&fixture.root, id).unwrap();
    assert_eq!(archived.session_id, id);
    assert!(!directory.exists());
    assert_eq!(contents(&archived.location), before);
    assert_eq!(
        std::fs::read_dir(&fixture.root).unwrap().count(),
        claims - 1
    );

    let mut session = fixture.request();
    let id = session.record().session_id;
    let selection = workflow::prepare_sign(&session, &fixture.tool, &fixture.policy).unwrap();
    drop(
        workflow::begin_sign_work(
            &mut session,
            &fixture.tool,
            &fixture.policy,
            &selection,
            OperatorAction::Unknown,
        )
        .unwrap(),
    );
    drop(session);
    let directory = fixture.root.join(id.to_string());
    let before = contents(&directory);
    let refused = workflow::archive(&fixture.root, id).unwrap_err();
    assert_eq!(
        kind(&refused),
        (ErrorCode::Interrupted, ErrorLayer::Session)
    );
    assert_eq!(contents(&directory), before);
    let absent = workflow::archive(&fixture.root, uuid::Uuid::new_v4()).unwrap_err();
    assert_eq!(kind(&absent), (ErrorCode::Interrupted, ErrorLayer::Session));
    assert!(session::SessionView::read(&fixture.root, id).is_ok());
}
