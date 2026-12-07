// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Create a request file for the signer of the selected policy or of a public
//! enrollment file. It creates no session.
use std::path::Path;

use ix_trace_rs::implements;

use super::super::owner::FlowResult;
use super::super::screens::{self, field};
use super::super::view::{Screen, Section};
use super::View;
use crate::enrollment::PublicEnrollment;
use crate::session::{read_bounded, HomeOperation};
use crate::statement::{render, Profile, Purpose};
use crate::workflow::{self, DEFAULT_LIFETIME_SECONDS};
use crate::{ErrorLayer, Result};

/// The two public fields of each purpose, and how they make it.
type Make = fn(String, String) -> Purpose;
const PURPOSES: [(&str, &str, &str, Make); 4] = [
    ("EA approval", "Repository", "Record ID", |a, b| {
        Purpose::EaApproval {
            repository: a,
            record_id: b,
        }
    }),
    ("Manual attestation", "Criterion", "Record ID", |a, b| {
        Purpose::ManualAttestation {
            criterion: a,
            record_id: b,
        }
    }),
    (
        "Relay instruction",
        "Destination lead",
        "Complete instruction",
        |a, b| Purpose::RelayInstruction {
            destination: a,
            instruction: b,
        },
    ),
    (
        "CLI command",
        "Complete command",
        "Working directory",
        |a, b| Purpose::CliApproval {
            command: a,
            working_directory: b,
        },
    ),
];

fn enrollment_file(path: &str) -> Result<PublicEnrollment> {
    PublicEnrollment::decode(&read_bounded(Path::new(path), ErrorLayer::Request)?)
        .map_err(|error| error.at(ErrorLayer::Request))
}

#[implements("FR-007-AC-11", "FR-007-AC-10", "FR-004-AC-23")]
pub(super) fn run(view: &mut View<'_, '_>) -> FlowResult<Screen> {
    view.require(HomeOperation::CreateRequest)?;
    let purposes = PURPOSES
        .iter()
        .map(|&(label, first, second, make)| (label.to_owned(), (first, second, make)))
        .collect();
    let (first_label, second_label, make) = view.pick("What are you approving?", purposes)?;
    let from_file = view.pick(
        "Who signs it?",
        vec![
            ("The signer of the selected policy".to_owned(), false),
            ("A public enrollment file".to_owned(), true),
        ],
    )?;
    let signer = if from_file {
        enrollment_file(&view.ask("Public enrollment file path", "")?)?
    } else {
        workflow::signer_enrollment(&view.selected.policy)?
    };
    let first = view.ask(first_label, "")?;
    let second = view.ask(second_label, "")?;
    let audience = view.ask("Expected verifier audience", "local")?;
    let subject_digest = view.ask(
        "Subject SHA-256 digest (sha256: followed by 64 hex digits)",
        "",
    )?;
    let lifetime = view.ask("Lifetime in seconds", &DEFAULT_LIFETIME_SECONDS.to_string())?;
    let output = view.ask("Fresh request output path", "")?;
    let statement = workflow::statement_for(
        &signer,
        make(first, second),
        audience,
        subject_digest,
        &lifetime,
    )?;
    let request = view.progress("Writing an immutable signing request…", || {
        workflow::create_request(statement, Profile::FullV2, Path::new(&output))
    })?;
    let text = render(request.statement(), Profile::FullV2)?;
    Ok(screens::result(
        "Request written",
        vec![
            field("Output", output),
            field("Signer", signer.principal().to_owned()),
            Section::Heading("EXACT REQUEST".into()),
            Section::ExactText(text),
        ],
        "Give the file to the signer, who chooses Sign a request.",
    ))
}
