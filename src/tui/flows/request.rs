// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Create a request file for the signer of the selected policy or of a public
//! enrollment file. It creates no session.
use std::path::Path;

use ix_trace_rs::implements;

use super::super::owner::FlowResult;
use super::super::screens::{self, field};
use super::super::view::form::{choice, text, Draft, Field};
use super::super::view::{Screen, ScreenKind, Section};
use super::View;
use crate::enrollment::PublicEnrollment;
use crate::session::{read_bounded, HomeOperation};
use crate::statement::{render, Profile, Purpose};
use crate::workflow::{self, DEFAULT_LIFETIME_SECONDS};
use crate::{ErrorLayer, Result};

/// The terminal form creates purposes with two public text fields. Release and
/// package requests use the typed statement-file CLI.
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

struct RequestDraft {
    purpose: usize,
    source: usize,
    local: Option<String>,
    file: String,
    values: [[String; 2]; PURPOSES.len()],
    audience: String,
    digest: String,
    seconds: String,
    output: String,
}
impl Draft for RequestDraft {
    #[implements("FR-007-AC-5")]
    fn title(&self) -> &'static str {
        "Create request"
    }
    #[implements("FR-007-AC-5")]
    fn submit(&self) -> &'static str {
        "Review request"
    }
    #[implements("FR-007-AC-5", "FR-007-AC-11")]
    fn fields(&mut self) -> Vec<Field<'_>> {
        let from_file = self.source == 1;
        let (_, first, second, _) = PURPOSES[self.purpose];
        let [a, b] = &mut self.values[self.purpose];
        let mut rows = vec![choice(
            "Purpose",
            &mut self.purpose,
            PURPOSES.iter().map(|p| p.0),
            "What needs approval? CLI commands and relay instructions are single-use.",
        )
        .group("APPROVAL")];
        if self.local.is_some() {
            rows.push(choice(
                "Signer",
                &mut self.source,
                ["Local policy", "Public enrollment file"],
                "The signer's enrollment determines which keys must sign.",
            ));
        }
        if from_file {
            rows.push(text(
                "Enrollment file",
                &mut self.file,
                "Use a public enrollment file from the person who will sign.",
            ));
        }
        rows.extend([
            text(first, a, "The signer will review this exact text.").check(valid_text),
            text(second, b, "This must identify the exact scope of approval.").check(valid_text),
            text(
                "Audience",
                &mut self.audience,
                "The intended verifier must independently expect this exact name.",
            )
            .atom()
            .group("VERIFICATION"),
            text(
                "Subject digest",
                &mut self.digest,
                "Paste the SHA-256 digest of the exact subject being approved.",
            )
            .check(|s| {
                (!crate::statement::is_digest(s))
                    .then_some("Use sha256: followed by 64 lowercase hexadecimal digits.")
            }),
            text(
                "Valid for (seconds)",
                &mut self.seconds,
                "300 seconds gives the signer five minutes from the start of review.",
            )
            .check(|s| {
                (!matches!(s.parse::<u64>(), Ok(1..)))
                    .then_some("Enter a positive whole number of seconds.")
            }),
            text(
                "Save request to",
                &mut self.output,
                "Choose a new file to give to the signer.",
            ),
        ]);
        rows
    }
    #[implements("FR-007-AC-5")]
    fn summary(&self, _width: u16) -> Vec<Section> {
        if self.source == 0 {
            vec![field(
                "Signer name",
                self.local.as_deref().unwrap_or_default(),
            )]
        } else {
            Vec::new()
        }
    }
}
#[implements("FR-007-AC-5")]
fn valid_text(s: &str) -> Option<&'static str> {
    crate::statement::validate_text(s)
        .err()
        .map(|_| "Use 1-256 printable ASCII characters without outer spaces.")
}
#[implements("FR-007-AC-11", "FR-007-AC-10", "FR-004-AC-23")]
pub(super) fn run(view: &mut View<'_, '_>) -> FlowResult<Screen> {
    view.require(HomeOperation::CreateRequest)?;
    let local = match workflow::policy_overview(&view.selected.policy) {
        workflow::PolicyOverview::Signer(name) | workflow::PolicyOverview::Verifier(name) => {
            Some(name)
        }
        _ => None,
    };
    let mut draft = RequestDraft {
        purpose: 0,
        source: usize::from(local.is_none()),
        local,
        file: String::new(),
        values: Default::default(),
        audience: "local".into(),
        digest: String::new(),
        seconds: DEFAULT_LIFETIME_SECONDS.to_string(),
        output: String::new(),
    };
    let statement = loop {
        view.edit(&mut draft)?;
        let signer = if draft.source == 1 {
            enrollment_file(&draft.file)?
        } else {
            workflow::signer_enrollment(&view.selected.policy)?
        };
        let [a, b] = draft.values[draft.purpose].clone();
        let statement = workflow::statement_for(
            &signer,
            PURPOSES[draft.purpose].3(a, b),
            draft.audience.clone(),
            draft.digest.clone(),
            &draft.seconds,
        )?;
        let sections = vec![
            field("Save to", &draft.output),
            Section::Heading("EXACT REQUEST".into()),
            Section::ExactText(render(&statement, Profile::FullV2)?),
        ];
        if view.review(Screen::choice(
            ScreenKind::Confirm,
            "Save this request?",
            sections,
            &["Save request", "Edit request"],
        ))? {
            break statement;
        }
    };
    let request = view.progress("Writing an immutable signing request…", || {
        workflow::create_request(statement, Profile::FullV2, Path::new(&draft.output))
    })?;
    let mut sections = screens::request_summary(request.statement());
    sections.push(field("Output", draft.output));
    Ok(screens::result(
        "Request written",
        sections,
        "Give this file to the signer for review and signing.",
    ))
}
