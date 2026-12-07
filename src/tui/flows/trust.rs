// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The public enrollment hand-over: the approver writes it, the receiver
//! confirms it against facts obtained elsewhere.
use std::path::Path;

use ix_trace_rs::implements;

use super::super::owner::FlowResult;
use super::super::screens::{self, field};
use super::super::view::{Screen, ScreenKind, Section};
use super::View;
use crate::authenticator::AuthenticatorClass;
use crate::keys::SignerMode;
use crate::session::HomeOperation;
use crate::workflow::{self, Expectation};

const MODES: [SignerMode; 5] = [
    SignerMode::Software,
    SignerMode::YubikeyTouch,
    SignerMode::YubikeyUv,
    SignerMode::YubikeyNoTouch,
    SignerMode::MacosNative,
];
const CLASSES: [AuthenticatorClass; 4] = [
    AuthenticatorClass::Software,
    AuthenticatorClass::YubikeyFido2,
    AuthenticatorClass::MacosSeBiometric,
    AuthenticatorClass::WindowsHelloTpm,
];

#[implements("FR-007-AC-10", "FR-014-AC-1", "FR-014-AC-5")]
pub(super) fn run(view: &mut View<'_, '_>) -> FlowResult<Screen> {
    let import = view.pick(
        "Hand a public enrollment over",
        vec![
            ("Export this signer's public enrollment".to_owned(), false),
            ("Import a signer's public enrollment".to_owned(), true),
        ],
    )?;
    if import {
        receive(view)
    } else {
        export(view)
    }
}

fn export(view: &mut View<'_, '_>) -> FlowResult<Screen> {
    view.require(HomeOperation::TrustExport)?;
    let output = view.ask("Fresh public enrollment output path", "")?;
    let policy = &view.selected.policy;
    let public = view.progress("Writing the public enrollment…", || {
        workflow::export_trust(policy, Path::new(&output))
    })?;
    let mut sections = vec![
        field("Principal", public.principal().to_owned()),
        field("Output", output),
    ];
    sections.extend(
        public
            .keys()
            .iter()
            .map(|key| field("Fingerprint", key.fingerprint.clone())),
    );
    Ok(screens::result(
        "Public enrollment written",
        sections,
        "Send the file, and tell the receiver the fingerprints, mode and class separately.",
    ))
}

#[implements("FR-014-AC-2", "FR-014-AC-5")]
fn receive(view: &mut View<'_, '_>) -> FlowResult<Screen> {
    view.require(HomeOperation::TrustImport)?;
    let file = view.ask("Public enrollment file path", "")?;
    let fingerprint = view.ask(
        "Expected primary fingerprint, obtained apart from the file",
        "",
    )?;
    let mode = view.pick(
        "Expected signer mode of the primary key",
        MODES
            .iter()
            .map(|&mode| (mode.as_str().to_owned(), mode))
            .collect(),
    )?;
    let declared_class = view.pick(
        "Expected declared class of the primary key",
        CLASSES
            .iter()
            .map(|&class| (class.as_str().to_owned(), class))
            .collect(),
    )?;
    let with_companion = view.pick(
        "Is a companion key expected?",
        vec![
            ("No companion key".to_owned(), false),
            ("A companion key".to_owned(), true),
        ],
    )?;
    let companion = with_companion
        .then(|| view.ask("Expected companion fingerprint", ""))
        .transpose()?;
    let expectation = Expectation {
        fingerprint: &fingerprint,
        mode,
        declared_class,
        companion_fingerprint: companion.as_deref(),
    };
    let tool = view.selected.tool()?;
    let policy = &view.selected.policy;
    let preview = view.progress("Checking the file against what you expect…", || {
        workflow::preview_trust(policy, &tool, Path::new(&file), &expectation)
    })?;
    view.confirm(Screen::choice(
        ScreenKind::Confirm,
        "Trust these keys",
        screens::trust_sections(&preview),
        &["Trust this signer", "Back"],
    ))?;
    let imported = view.progress("Writing the verifier policy…", || {
        workflow::import_trust(
            policy,
            &tool,
            Path::new(&file),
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
