// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Foreground Git approval using the same terminal owner as standalone signing.
use super::{
    screens, Dashboard, FlowError, FlowResult, Screen, ScreenKind, Section, SignedGitApproval,
    TerminalOwner,
};
use crate::workflow::git_approval::Approval;
use crate::Result;
use ix_trace_rs::implements;
use std::path::Path;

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
fn guide(owner: &mut TerminalOwner, approval: Approval) -> FlowResult<SignedGitApproval> {
    let mut app = Dashboard {
        color: ix_cli_kit::streams::ColorChoice::Auto
            .decide(true, std::env::var_os("NO_COLOR").is_some()),
        ..Default::default()
    };
    let label = approval.label();
    let mut info = vec![
        screens::field("Registered signer", &label),
        Section::Note(
            "This set matches the independent verifier policy. Review the Git tag before signing."
                .into(),
        ),
    ];
    for key in approval.keys() {
        info.push(screens::field(
            &format!("{:?} · {}", key.role, key.key_type.keygen_name()),
            &key.fingerprint,
        ));
    }
    let count = approval.keys().count();
    let selected = owner.choose_screen(
        &mut app,
        Screen::choice(
            ScreenKind::Choice,
            "EA approval · Device touch",
            info,
            &["Use this key set", "Cancel"],
        ),
    )?;
    if selected != 0 {
        return Err(FlowError::Back);
    }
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
