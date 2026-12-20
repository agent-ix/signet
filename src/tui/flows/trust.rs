// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The public enrollment hand-over: the approver writes it, the receiver
//! confirms it against facts obtained elsewhere.
use std::path::Path;

use ix_trace_rs::implements;

use super::super::owner::FlowResult;
use super::super::screens::{self, field};
use super::super::view::form::{choice, text, Draft, Field};
use super::super::view::{Screen, ScreenKind, Section};
use super::View;
use crate::authenticator::AuthenticatorClass;
use crate::keys::SignerMode;
use crate::session::HomeOperation;
use crate::workflow::{self, Expectation};

const MODES: [SignerMode; 7] = [
    SignerMode::Software,
    SignerMode::YubikeyTouch,
    SignerMode::YubikeyUv,
    SignerMode::YubikeyNoTouch,
    SignerMode::MacosNative,
    SignerMode::LinuxFingerprint,
    SignerMode::WindowsHello,
];
const CLASSES: [AuthenticatorClass; 6] = [
    AuthenticatorClass::Software,
    AuthenticatorClass::YubikeyFido2,
    AuthenticatorClass::MacosSeBiometric,
    AuthenticatorClass::WindowsHelloTpm,
    AuthenticatorClass::LinuxTpm,
    AuthenticatorClass::WindowsPlatform,
];

#[implements("FR-007-AC-10", "FR-014-AC-1", "FR-014-AC-5")]
pub(super) fn run(view: &mut View<'_, '_>) -> FlowResult<Screen> {
    if view.require(HomeOperation::TrustExport).is_err() {
        receive(view)
    } else {
        export(view)
    }
}

#[implements("FR-014-AC-1", "FR-007-AC-5")]
fn export(view: &mut View<'_, '_>) -> FlowResult<Screen> {
    view.require(HomeOperation::TrustExport)?;
    let output = view.ask(
        "Save enrollment to",
        "Choose a new file for your public identity. Compare fingerprints separately.",
    )?;
    let policy = &view.selected.policy;
    let public = view.progress("Writing the public enrollment…", || {
        workflow::export_trust(policy, Path::new(&output))
    })?;
    let mut sections = vec![
        field("Signer name", public.principal().to_owned()),
        field("Output", output),
    ];
    for key in public.keys().iter() {
        sections.push(Section::Heading(
            format!("{:?} KEY", key.role).to_uppercase(),
        ));
        sections.push(field("Mode", key.mode.as_str()));
        sections.push(field("Declared class", key.declared_class.as_str()));
        sections.push(field("Fingerprint", &key.fingerprint));
    }
    Ok(screens::result(
        "Public enrollment written",
        sections,
        "Send the file, and tell the receiver the fingerprints, mode and class separately.",
    ))
}

#[derive(Default)]
struct Trust {
    file: String,
    fingerprint: String,
    mode: usize,
    class: usize,
    dual: usize,
    companion: String,
}
impl Draft for Trust {
    #[implements("FR-007-AC-5")]
    fn title(&self) -> &'static str {
        "Trust a signer"
    }
    #[implements("FR-007-AC-5")]
    fn submit(&self) -> &'static str {
        "Compare with enrollment"
    }
    #[implements("FR-007-AC-5", "FR-014-AC-2", "FR-014-AC-5")]
    fn fields(&mut self) -> Vec<Field<'_>> {
        let dual = self.dual == 1;
        let mut rows = vec![
            text(
                "Enrollment file",
                &mut self.file,
                "Use the public enrollment file you received.",
            ),
            text(
                "Primary fingerprint",
                &mut self.fingerprint,
                "Enter the full fingerprint confirmed independently with the signer.",
            )
            .fingerprint()
            .group("EXPECTED DETAILS"),
            choice(
                "Expected mode",
                &mut self.mode,
                MODES.map(SignerMode::as_str),
                "How the signer uses the primary key.",
            ),
            choice(
                "Declared class",
                &mut self.class,
                CLASSES.map(AuthenticatorClass::as_str),
                "The signer declares this class. It cannot prove the hardware model.",
            ),
            choice(
                "Companion",
                &mut self.dual,
                ["None", "Expected"],
                "Check whether a second software key signs each request.",
            ),
        ];
        if dual {
            rows.push(
                text(
                    "Companion fingerprint",
                    &mut self.companion,
                    "Use the separately confirmed companion key fingerprint.",
                )
                .fingerprint(),
            );
        }
        rows
    }
    #[implements("FR-007-AC-5")]
    fn summary(&self, _width: u16) -> Vec<Section> {
        vec![Section::Text(
            "Confirm fingerprints, mode and class with the signer over a separate channel.".into(),
        )]
    }
}
#[implements("FR-014-AC-2", "FR-014-AC-5")]
fn receive(view: &mut View<'_, '_>) -> FlowResult<Screen> {
    view.require(HomeOperation::TrustImport)?;
    let mut draft = Trust::default();
    let tool = view.selected.tool()?;
    let policy = &view.selected.policy;
    let (preview, expectation) = loop {
        view.edit(&mut draft)?;
        let expectation = Expectation {
            fingerprint: &draft.fingerprint,
            mode: MODES[draft.mode],
            declared_class: CLASSES[draft.class],
            companion_fingerprint: (draft.dual == 1).then_some(draft.companion.as_str()),
        };
        let preview = view.progress("Checking the file against what you expect…", || {
            workflow::preview_trust(policy, &tool, Path::new(&draft.file), &expectation)
        })?;
        if view.review(Screen::choice(
            ScreenKind::Confirm,
            "Trust these keys",
            screens::trust_sections(&preview),
            &["Trust this signer", "Edit expected details"],
        ))? {
            break (preview, expectation);
        }
    };
    let imported = view.progress("Writing the verifier policy…", || {
        workflow::import_trust(
            policy,
            &tool,
            Path::new(&draft.file),
            &expectation,
            &preview.digest,
        )
    })?;
    let mut sections = screens::trust_sections(&imported);
    sections.push(Section::Note(
        "This directory now verifies for this signer only.".into(),
    ));
    Ok(screens::result(
        "Signer trusted",
        sections,
        "Verify a response from this signer.",
    ))
}
