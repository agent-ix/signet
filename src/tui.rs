// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Keyboard-driven local workflow. A
//! driver of the core, split into the terminal machine, the terminal owner, the
//! views and one flow per menu action.
use std::path::Path;

use crossterm::event::{Event, KeyEventKind};
use ix_trace_rs::implements;

use crate::acceptance::PolicySources;
use crate::identity::LocalPolicy;
use crate::Result;

mod flows;
pub(crate) mod git_approval;
pub use crate::workflow::git_approval::{SignedGitApproval, SignedGitTag};
pub use git_approval::{sign_git_approval, sign_git_tag};
pub(crate) mod host;
mod machine;
mod owner;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod registration;
mod screens;
mod signet_art;
mod signet_asset;
mod view;

pub use owner::TerminalOwner;
pub use view::{
    draw, safe_text, Controls, Dashboard, Interaction, Screen, ScreenKind, Section, Tone,
};

use flows::{Selected, View};
use owner::{is_interrupt, FlowError, FlowResult};
use view::MenuAction;

/// The view after a flow ends: its own result, the refreshed overview after
/// Back, or the refusal with its code and layer.
#[implements("FR-007-AC-5", "FR-007-AC-7", "FR-007-AC-9")]
fn finished(result: FlowResult<Screen>, policy: &LocalPolicy, selected: &mut usize) -> Screen {
    match result {
        Ok(screen) => screen,
        Err(FlowError::Back | FlowError::Quit) => {
            let (screen, next) = screens::overview(policy);
            *selected = next.index();
            screen
        }
        Err(FlowError::Failed(error)) => {
            let mut sections = vec![screens::error_section("Operation error", &error)];
            sections.extend(screens::next_action(
                "Choose Saved sessions to inspect any retained operation.",
            ));
            Screen::new(ScreenKind::Error, "Operation needs attention", sections)
        }
    }
}

#[implements("FR-007-AC-9", "FR-007-AC-10")]
fn refresh_menu(app: &mut Dashboard, policy: &LocalPolicy) {
    use crate::session::HomeOperation as Op;
    let offers = crate::workflow::home_offers(policy);
    let offered = |op| {
        offers
            .iter()
            .any(|(operation, result)| *operation == op && result.is_ok())
    };
    app.can_share = offered(Op::TrustExport);
    for (action, available) in [
        (MenuAction::Enroll, offered(Op::Enroll)),
        (MenuAction::Sign, offered(Op::ImportRequest)),
        (MenuAction::Verify, offered(Op::Verify)),
        (
            MenuAction::Trust,
            offered(Op::TrustExport) || offered(Op::TrustImport),
        ),
    ] {
        app.hidden[action.index()] = !available;
    }
    if app.hidden[app.selected] {
        app.selected = screens::overview(policy).1.index();
    }
}

/// Start the interactive product; automation never calls this entry point. The
/// home, tool path, policy directory and verifier sources are the command
/// line's.
#[implements(
    "FR-007-AC-1",
    "FR-007-AC-2",
    "FR-007-AC-7",
    "FR-007-AC-8",
    "FR-007-AC-9",
    "FR-007-AC-12",
    "FR-007-AC-13"
)]
pub fn run(home: &Path, keygen: &Path, policy: &Path, verifier: &PolicySources) -> Result<()> {
    run_with_enrollment(home, keygen, policy, verifier, flows::enroll)
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn native_fixture(home: &Path, keygen: &Path, policy: &Path) -> Result<()> {
    run_with_enrollment(
        home,
        keygen,
        policy,
        &PolicySources::default(),
        flows::enroll_native_fixture,
    )
}

fn run_with_enrollment(
    home: &Path,
    keygen: &Path,
    policy: &Path,
    verifier: &PolicySources,
    enroll: impl Fn(&mut View<'_, '_>) -> FlowResult<Screen>,
) -> Result<()> {
    let mut selected = Selected {
        set: crate::workflow::key_sets::KeySet::for_policy(home, policy),
        home,
        keygen,
        policy: LocalPolicy::new(policy),
        verifier,
    };
    let mut owner = TerminalOwner::enter()?;
    let (screen, suggested) = screens::overview(&selected.policy);
    let mut app = Dashboard {
        selected: suggested.index(),
        color: ix_cli_kit::streams::ColorChoice::Auto
            .decide(true, std::env::var_os("NO_COLOR").is_some()),
        screen,
        ..Dashboard::default()
    };
    refresh_menu(&mut app, &selected.policy);
    loop {
        owner.render(&app)?;
        let Some(Event::Key(key)) = owner.read_event(&mut app)? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        if is_interrupt(key) {
            return owner.quit();
        }
        let Some(action) = app
            .key(key.code)
            .and_then(|index| MenuAction::ALL.get(index).copied())
        else {
            continue;
        };
        if action == MenuAction::Exit {
            return owner.quit();
        }
        app.scroll = 0;
        app.evidence = None;
        owner.begin();
        let result = if action == MenuAction::Manage {
            flows::manage(&mut owner, &mut app, &mut selected, policy)
        } else {
            flows::run(
                &mut View {
                    owner: &mut owner,
                    app: &mut app,
                    selected: &selected,
                },
                action,
                &enroll,
            )
        };
        if matches!(result, Err(FlowError::Quit)) {
            return Ok(());
        }
        owner.end()?;
        app.scroll = 0;
        app.screen = finished(result, &selected.policy, &mut app.selected);
        refresh_menu(&mut app, &selected.policy);
    }
}

#[cfg(test)]
mod tests {
    use crossterm::event::KeyCode;
    use ix_trace_rs::trace;

    use super::*;
    use crate::enrollment::{EnrolledKey, Enrollment, PublicKey};
    use crate::identity::IdentityPolicy;
    use crate::keys::{KeyRole, KeyType, SignerMode};
    use crate::{session, workflow, Error, ErrorCode, ErrorLayer};

    fn configured(home: &Path) -> LocalPolicy {
        let directory = home.join("policy");
        session::private_dir(&directory, ErrorLayer::Policy).unwrap();
        let fingerprint = format!("SHA256:{}", "A".repeat(43));
        let enrollment = Enrollment::new(
            "preview-operator",
            vec![EnrolledKey {
                public: PublicKey {
                    role: KeyRole::Primary,
                    mode: SignerMode::Software,
                    key_type: KeyType::Ed25519,
                    declared_class: crate::openssh::AuthenticatorClass::Software,
                    fingerprint,
                    allowed_signers_line: crate::identity::canonical_line(
                        "preview-operator",
                        "ssh-ed25519",
                        "AAAA",
                    ),
                },
                handle: home.join("never-read-private-handle"),
                public_key: home.join("never-probed-public-key"),
                native_identity: None,
                passphrase_protected: false,
            }],
        )
        .unwrap();
        let allowed = enrollment.allowed_signers();
        session::write_new(
            &directory.join("enrollment.json"),
            &serde_json::to_vec(&enrollment).unwrap(),
            ErrorLayer::Policy,
        )
        .unwrap();
        session::write_new(
            &directory.join("allowed-signers"),
            &allowed,
            ErrorLayer::Policy,
        )
        .unwrap();
        LocalPolicy::new(&directory)
    }

    #[test]
    #[trace("FR-007-AC-9")]
    fn overview_reads_only_validated_public_metadata_and_back_refreshes_selection() {
        let home = tempfile::tempdir().unwrap();
        let of = |home: &Path| screens::overview(&LocalPolicy::new(&home.join("policy")));
        let (empty, selected) = of(home.path());
        assert_eq!(selected, MenuAction::Enroll);
        assert_eq!(empty.kind, ScreenKind::Overview);
        assert_eq!(
            std::fs::read_dir(home.path()).unwrap().count(),
            0,
            "empty overview created state"
        );
        let policy = configured(home.path());
        let (screen, suggested) = of(home.path());
        assert_eq!(suggested, MenuAction::CreateRequest);
        let mut selected = suggested.index();
        assert!(screen
            .sections
            .contains(&screens::field("Configured as", "preview-operator")));
        assert!(
            !policy.directory().join("lock").exists(),
            "advisory inspection acquired a lock"
        );
        assert!(!home.path().join("never-read-private-handle").exists());
        std::fs::remove_file(policy.directory().join("allowed-signers")).unwrap();
        let attention = finished(Err(FlowError::Back), &policy, &mut selected);
        assert_eq!(attention.kind, ScreenKind::Error);
        assert_eq!(
            selected,
            MenuAction::Setup.index(),
            "partial policy must not select Enroll/Create request"
        );
        // The ordinary authorizing snapshot re-reads the changed pair and refuses;
        // it does not reuse the earlier advisory overview's successful metadata.
        assert_eq!(policy.snapshot().err().unwrap().code, ErrorCode::Policy);
        assert!(policy.directory().join("lock").exists());
    }

    #[test]
    #[trace("FR-005-AC-3", "FR-007-AC-9")]
    fn advisory_policy_refuses_partial_malformed_and_mixed_publication_pairs_without_writes() {
        for damage in [
            "missing-metadata",
            "missing-allowed",
            "malformed",
            "mixed-pair",
            "symlink",
        ] {
            let home = tempfile::tempdir().unwrap();
            let policy = configured(home.path());
            let metadata = policy.directory().join("enrollment.json");
            let allowed = policy.directory().join("allowed-signers");
            match damage {
                "missing-metadata" => std::fs::remove_file(&metadata).unwrap(),
                "missing-allowed" => std::fs::remove_file(&allowed).unwrap(),
                "malformed" => std::fs::write(&metadata, b"{}").unwrap(),
                "mixed-pair" => std::fs::write(&allowed, b"other-publication-bytes").unwrap(),
                "symlink" => {
                    std::fs::remove_file(&metadata).unwrap();
                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                    std::os::unix::fs::symlink(home.path().join("absent"), &metadata).unwrap();
                }
                _ => unreachable!(),
            }
            let result = workflow::policy_overview(&policy);
            assert!(
                matches!(
                    result,
                    workflow::PolicyOverview::Attention(Error {
                        code: ErrorCode::Policy,
                        ..
                    })
                ),
                "{damage} was treated as absence or a valid policy"
            );
            assert!(
                !policy.directory().join("lock").exists(),
                "{damage} created an advisory lock"
            );
        }
        let home = tempfile::tempdir().unwrap();
        session::private_dir(&home.path().join("policy"), ErrorLayer::Policy).unwrap();
        assert!(matches!(
            workflow::policy_overview(&LocalPolicy::new(&home.path().join("policy"))),
            workflow::PolicyOverview::Unconfigured
        ));
        assert_eq!(
            std::fs::read_dir(home.path().join("policy"))
                .unwrap()
                .count(),
            0
        );
    }

    #[test]
    #[trace("FR-007-AC-6", "FR-007-AC-7")]
    fn exact_confirmation_and_back_do_not_flatten_workflow_failures() {
        let home = tempfile::tempdir().unwrap();
        let mut selected = MenuAction::Exit.index();
        let policy = LocalPolicy::new(&home.path().join("policy"));
        let text = "version: 1\ncommand: echo accepted\nspacing:  x  y\n";
        let screen = screens::signing_confirmation(text);
        assert!(screen.sections.contains(&Section::ExactText(text.into())));
        for screen in [
            Screen::form("Principal", "operator"),
            Screen::choice(
                ScreenKind::Choice,
                "Choose a signer",
                vec![],
                &["Software", "YubiKey"],
            ),
            Screen::choice(
                ScreenKind::Choice,
                "Choose a session",
                vec![],
                &["a session"],
            ),
            screen,
        ] {
            let mut app = Dashboard {
                screen,
                ..Dashboard::default()
            };
            assert_eq!(app.interact(KeyCode::Esc), Interaction::Back);
            let result = finished(Err(FlowError::Back), &policy, &mut selected);
            assert_eq!(result.kind, ScreenKind::Overview);
            assert!(!result.sections.iter().any(|s| matches!(
                s,
                Section::Status {
                    tone: Tone::Negative,
                    ..
                }
            )));
        }
        for code in [
            ErrorCode::Cancelled,
            ErrorCode::Interrupted,
            ErrorCode::Signature,
        ] {
            // A workflow/device error, even one named Cancelled, is never UI Back.
            let result = finished(
                Err(Error::new(code, ErrorLayer::Device, "retained device outcome").into()),
                &policy,
                &mut selected,
            );
            assert_eq!(result.kind, ScreenKind::Error);
            assert!(result.sections.iter().any(|s| matches!(s,
                Section::Status { tone: Tone::Negative, value, .. } if value.contains("retained device outcome"))));
        }
    }
}
