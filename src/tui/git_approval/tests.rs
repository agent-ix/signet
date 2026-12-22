// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use std::cell::Cell;

use ix_trace_rs::trace;

use super::*;
use crate::statement::ArtifactSubject;
use crate::workflow::git_approval::{
    assemble_purpose,
    tests::{enrollment, payload},
};

#[path = "../../../tests/common/view.rs"]
mod view;

const CHILD: &str = "signet-purpose-terminal-fixture";
const ARMOR: &[u8] = b"-----BEGIN SSH SIGNATURE-----\nYWJj\n-----END SSH SIGNATURE-----\n";

#[test]
#[trace("FR-021-AC-3", "FR-007-AC-3")]
fn git_purpose_terminal_reaches_confirmations_and_completes_or_cancels() {
    if std::env::args().any(|arg| arg == CHILD) {
        run_child();
        return;
    }
    for (release, cancel_after) in [
        (false, Some(0)),
        (true, Some(2)),
        (false, None),
        (true, None),
    ] {
        let root = tempfile::tempdir().unwrap();
        if release {
            std::fs::write(root.path().join("release"), b"").unwrap();
        }
        if let Some(count) = cancel_after {
            std::fs::write(root.path().join("cancel"), count.to_string()).unwrap();
        }
        let mut screen = view::ViewDriver::launch_fixture(
            &std::env::current_exe().unwrap(),
            root.path(),
            &[
                "--exact",
                "tui::git_approval::tests::git_purpose_terminal_reaches_confirmations_and_completes_or_cancels",
                "--nocapture",
                "--skip",
                CHILD,
            ],
        );
        screen.step("Use this key set", view::ENTER);
        for (index, heading) in [
            "Signet purpose / Companion key",
            "Signet purpose / Primary key",
            "Git transport / Companion key",
            "Git transport / Primary key",
        ]
        .into_iter()
        .enumerate()
        {
            let frame = screen.see(heading);
            assert!(frame.contains("SHA256:"));
            if index < 2 {
                assert!(frame.contains("example/project"));
            } else {
                assert!(frame.contains("EXACT TAG PROPOSAL"));
                assert!(frame.contains("Signet purpose proof digest"));
            }
            if cancel_after == Some(index) {
                screen.send(view::ESCAPE);
                break;
            }
            screen.send(view::ENTER);
        }
        assert!(screen.ended());
    }
}

fn run_child() {
    let root = std::env::current_dir().unwrap();
    let (_, receiver) = enrollment(&root, true);
    let base = format!("{}{}", payload(), git_tag::MODE_LINE);
    let audience = "example/project";
    let purpose = if root.join("release").is_file() {
        Purpose::Release {
            tag: "refs/tags/ea-check".to_owned(),
            manifest_digest: statement::digest(b"manifest"),
            subjects: ["record", "snapshot"]
                .into_iter()
                .map(|name| ArtifactSubject {
                    name: name.to_owned(),
                    digest: statement::digest(name.as_bytes()),
                })
                .collect(),
        }
    } else {
        Purpose::EaApproval {
            repository: audience.to_owned(),
            record_id: "R1".to_owned(),
        }
    };
    let request = Request::new(
        statement_for(
            &receiver,
            purpose,
            audience.to_owned(),
            statement::digest(base.as_bytes()),
            &DEFAULT_LIFETIME_SECONDS.to_string(),
        )
        .unwrap(),
        Profile::FullV2,
    )
    .unwrap();
    let handoffs = Cell::new(0);
    let result = interact_purpose(&base, "alice", &receiver, &request, |prompt| {
        let tag = assemble_purpose(&base, &receiver, &request, |key, _, _, digest| {
            prompt(key, digest, &|| {
                handoffs.set(handoffs.get() + 1);
                Ok(Verified::fixture(ARMOR))
            })
        })?;
        Ok(SignedGitTag {
            tag,
            receiver: receiver.clone(),
        })
    })
    .unwrap();

    if let Ok(cancelled_after) = std::fs::read_to_string(root.join("cancel")) {
        assert!(result.is_none());
        assert_eq!(handoffs.get(), cancelled_after.parse::<usize>().unwrap());
    } else {
        let tag = result.expect("all reviewed signing steps completed").tag;
        let (recovered, response) = git_tag::decode_payload(&tag, tag.len() - ARMOR.len()).unwrap();
        assert_eq!(recovered, base);
        assert_eq!(response.request(), &request);
        assert_eq!(handoffs.get(), 4);
    }
}
