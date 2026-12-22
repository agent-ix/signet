// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Foreground Git tag signing using the same terminal owner as standalone signing.
use super::{
    screens, Dashboard, FlowError, FlowResult, Screen, ScreenKind, Section, SignedGitApproval,
    SignedGitTag, TerminalOwner,
};
use crate::enrollment::{PublicEnrollment, PublicKey};
use crate::git_tag;
use crate::statement::{self, Profile, Purpose, Request};
use crate::workflow::git_approval::{Approval, Verified};
use crate::workflow::{statement_for, DEFAULT_LIFETIME_SECONDS};
use crate::Result;
use ix_trace_rs::implements;
use std::path::Path;

#[cfg(all(test, unix))]
mod tests;

/// Review and sign a carrier-free UTF-8 EA device_touch annotated tag payload.
/// EA must validate the record, target, tag name, tagger and meaning before calling.
/// Supply trusted local configuration, never paths taken from the tag or repository.
/// The receiver must already hold an independently imported verifier-only policy.
/// Owns the foreground terminal until completion. Back or quit returns Ok(None).
/// This does not write Git objects, publish refs, or decide whether EA approves.
#[implements("FR-007-AC-19", "FR-007-AC-20")]
pub fn sign_git_approval(
    home: &Path,
    verifier_policy: &Path,
    keygen: &Path,
    payload: &str,
) -> Result<Option<SignedGitApproval>> {
    let approval = Approval::prepare(home, verifier_policy, keygen, payload)?;
    interact(approval)
}

/// Present and sign an exact carrier-free annotated tag as a Signet purpose
/// followed by native Git transport. The receiver, audience and tool location
/// are selected and trusted by the caller. Back or quit returns Ok(None).
/// The caller owns verification of the completed tag and publication of refs.
#[implements("FR-021-AC-3")]
pub fn sign_git_tag(
    home: &Path,
    keygen: &Path,
    payload: &str,
    purpose: Purpose,
    audience: &str,
    receiver: &PublicEnrollment,
    require_user_verification: bool,
) -> Result<Option<SignedGitTag>> {
    git_tag::check_purpose(payload, &purpose, audience)?;
    let statement = statement_for(
        receiver,
        purpose,
        audience.to_owned(),
        statement::digest(payload.as_bytes()),
        &DEFAULT_LIFETIME_SECONDS.to_string(),
    )?;
    let request = Request::new(statement, Profile::FullV2)?;
    let plan = Approval::prepare_purpose(
        home,
        keygen,
        payload,
        receiver,
        &request,
        require_user_verification,
    )?;
    interact_purpose(
        plan.payload(),
        &plan.label(),
        plan.receiver(),
        &request,
        |prompt| plan.run_purpose(&request, prompt),
    )
}

type PurposePrompt<'a> =
    dyn FnMut(&PublicKey, Option<&str>, &dyn Fn() -> Result<Verified>) -> FlowResult<Verified> + 'a;

#[implements("FR-021-AC-3", "FR-007-AC-3")]
fn interact_purpose(
    payload: &str,
    label: &str,
    receiver: &PublicEnrollment,
    request: &Request,
    run: impl FnOnce(&mut PurposePrompt<'_>) -> FlowResult<SignedGitTag>,
) -> Result<Option<SignedGitTag>> {
    let mut owner = TerminalOwner::enter()?;
    owner.begin();
    match guide_purpose(&mut owner, payload, label, receiver, request, run) {
        Ok(tag) => Ok(Some(tag)),
        Err(FlowError::Back | FlowError::Quit) => Ok(None),
        Err(FlowError::Failed(error)) => crate::workflow::git_approval::child_failure(error),
    }
}

#[implements("FR-021-AC-3", "FR-007-AC-3")]
fn guide_purpose(
    owner: &mut TerminalOwner,
    payload: &str,
    label: &str,
    receiver: &PublicEnrollment,
    request: &Request,
    run: impl FnOnce(&mut PurposePrompt<'_>) -> FlowResult<SignedGitTag>,
) -> FlowResult<SignedGitTag> {
    let mut app = Dashboard {
        color: ix_cli_kit::streams::ColorChoice::Auto
            .decide(true, std::env::var_os("NO_COLOR").is_some()),
        ..Default::default()
    };
    choose_key_set(
        owner,
        &mut app,
        "Signet Git tag",
        label,
        receiver.keys().iter(),
    )?;
    let count = receiver.keys().iter().count() * 2;
    let base = payload.replace('\\', "\\\\");
    let rendering = statement::render(request.statement(), Profile::FullV2)?;
    let mut number = 0;
    run(&mut |key, proof_digest, sign| {
        number += 1;
        let step = screens::KeyStep {
            mode: key.mode,
            declared_class: key.declared_class,
            number,
            count,
            enrolling: false,
        };
        let layer = if proof_digest.is_some() {
            "Git transport"
        } else {
            "Signet purpose"
        };
        let heading = format!("{layer} / {:?} key", key.role);
        let mut sections = vec![
            screens::field("Signer", label),
            screens::field("Fingerprint", &key.fingerprint),
            Section::SigningStep {
                current: number,
                total: count,
            },
            Section::Note(step.instruction().into()),
        ];
        if let Some(digest) = proof_digest {
            sections.push(screens::field("Signet purpose proof digest", digest));
            sections.push(Section::Heading("EXACT TAG PROPOSAL".into()));
            sections.push(Section::ExactText(base.clone()));
        } else {
            sections.push(Section::ExactText(rendering.clone()));
        }
        owner.confirm(
            &mut app,
            Screen::choice(ScreenKind::Confirm, &heading, sections, &["Sign", "Cancel"]),
        )?;
        owner.hand_off(|| {
            screens::prompt(&heading, None, app.color, &step)?;
            sign()
        })
    })
}

#[implements("FR-007-AC-19")]
pub(crate) fn interact(approval: Approval) -> Result<Option<SignedGitApproval>> {
    let mut owner = TerminalOwner::enter()?;
    owner.begin();
    let result = guide(&mut owner, approval);
    match result {
        Ok(signed) => Ok(Some(signed)),
        Err(FlowError::Back | FlowError::Quit) => Ok(None),
        Err(FlowError::Failed(e)) => crate::workflow::git_approval::child_failure(e),
    }
}

#[implements("FR-007-AC-19", "FR-007-AC-20")]
fn choose_key_set<'a>(
    owner: &mut TerminalOwner,
    app: &mut Dashboard,
    title: &str,
    label: &str,
    keys: impl Iterator<Item = &'a PublicKey>,
) -> FlowResult<()> {
    let mut info = vec![
        screens::field("Registered signer", label),
        Section::Note(
            "This set matches the independent verifier policy. Review the Git tag before signing."
                .into(),
        ),
    ];
    for key in keys {
        info.push(screens::field(
            &format!("{:?} · {}", key.role, key.key_type.keygen_name()),
            &key.fingerprint,
        ));
    }
    let selected = owner.choose_screen(
        app,
        Screen::choice(
            ScreenKind::Choice,
            title,
            info,
            &["Use this key set", "Cancel"],
        ),
    )?;
    if selected == 0 {
        Ok(())
    } else {
        Err(FlowError::Back)
    }
}

#[implements("FR-007-AC-19", "FR-007-AC-20")]
fn guide(owner: &mut TerminalOwner, approval: Approval) -> FlowResult<SignedGitApproval> {
    let mut app = Dashboard {
        color: ix_cli_kit::streams::ColorChoice::Auto
            .decide(true, std::env::var_os("NO_COLOR").is_some()),
        ..Default::default()
    };
    let label = approval.label();
    choose_key_set(
        owner,
        &mut app,
        "EA approval · Device touch",
        &label,
        approval.keys(),
    )?;
    let count = approval.keys().count();
    let mut number = 0;
    approval.run(|key, payload, sign| {
        number += 1;
        let step = screens::KeyStep {
            mode: key.mode,
            declared_class: key.declared_class,
            number,
            count,
            enrolling: false,
        };
        let heading = format!("EA Git approval  /  {:?} key", key.role);
        let review = Screen::choice(
            ScreenKind::Confirm,
            &heading,
            vec![
                screens::field("Signer", &label),
                screens::field("Fingerprint", &key.fingerprint),
                Section::SigningStep {
                    current: number,
                    total: count,
                },
                Section::Note(step.instruction().into()),
                Section::Heading("EXACT TAG PAYLOAD".into()),
                // safe_text escapes non-ASCII. Quote literal backslashes first so
                // an escape typed in the tag cannot imitate a displayed character.
                Section::ExactText(payload.replace('\\', "\\\\")),
            ],
            &["Sign these bytes", "Cancel"],
        );
        owner.confirm(&mut app, review)?;
        owner.hand_off(|| {
            screens::prompt(&heading, None, app.color, &step)?;
            sign()
        })
    })
}
