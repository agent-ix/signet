// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Choose a route and enroll its keys, or continue a saved enrollment.
use std::path::Path;

use ix_trace_rs::implements;

use super::super::owner::FlowResult;
use super::super::screens::{self, field};
use super::super::view::{Screen, Section};
use super::View;
use crate::authenticator::AuthenticatorClass;
use crate::enrollment::EnrollmentRoute;
use crate::identity::NativeImport;
use crate::keys::{CompanionRule, KeyType, SignerMode};
use crate::openssh::OpenSsh;
use crate::session::{HomeOperation, OperatorAction, Session};
use crate::workflow::{self, NextStep};
use crate::Result;

/// The enrollment routes of the dashboard, software first. A platform P-256
/// key is never preselected and always has a companion.
const ROUTES: [(&str, SignerMode, Option<AuthenticatorClass>); 6] = [
    ("Software key", SignerMode::Software, None),
    ("YubiKey · touch", SignerMode::YubikeyTouch, None),
    (
        "YubiKey · user verification (PIN or biometric)",
        SignerMode::YubikeyUv,
        None,
    ),
    (
        "YubiKey · no required touch",
        SignerMode::YubikeyNoTouch,
        None,
    ),
    (
        "macOS native · import exact existing identity, with companion",
        SignerMode::MacosNative,
        None,
    ),
    (
        "Windows Hello TPM security key · touch, with companion",
        SignerMode::YubikeyTouch,
        Some(AuthenticatorClass::WindowsHelloTpm),
    ),
];

fn route(mode: SignerMode, class: Option<AuthenticatorClass>) -> EnrollmentRoute {
    let mut route = EnrollmentRoute {
        class,
        ..EnrollmentRoute::new(mode)
    };
    route.companion = route.companion_rule() == CompanionRule::Required;
    route
}
fn typed(key_type: KeyType) -> String {
    format!(
        "{} · tier {}",
        key_type.keygen_name(),
        key_type.tier().as_str()
    )
}
/// The tier a companion on this route would have.
fn companion_label(route: EnrollmentRoute) -> Result<String> {
    let plan = EnrollmentRoute {
        companion: true,
        ..route
    }
    .plan("operator")?;
    Ok(plan.keys().companion().map_or_else(
        || "Add a companion key".to_owned(),
        |key| format!("Add a companion key · {}", typed(key.key_type())),
    ))
}

#[implements(
    "FR-007-AC-4",
    "FR-007-AC-5",
    "FR-007-AC-7",
    "FR-005-AC-17",
    "FR-007-AC-10"
)]
pub(super) fn run(view: &mut View<'_, '_>) -> FlowResult<Screen> {
    view.require(HomeOperation::Enroll)?;
    let routes = ROUTES
        .iter()
        .map(|&(label, mode, class)| (label.to_owned(), route(mode, class)))
        .collect();
    let mut chosen = view.pick("Choose your signer", routes)?;
    let types = chosen.key_types();
    if types.len() > 1 {
        let options = types
            .into_iter()
            .map(|key_type| (typed(key_type), key_type))
            .collect();
        chosen.key_type = Some(view.pick("Choose the primary key type", options)?);
    }
    if chosen.companion_rule() == CompanionRule::Optional {
        chosen.companion = view.pick(
            "Add a post-quantum companion key?",
            vec![
                ("One key".to_owned(), false),
                (companion_label(chosen)?, true),
            ],
        )?;
    }
    let principal = view.ask("Principal to authorize", "operator")?;
    let plan = chosen.plan(&principal)?;
    let mut fields = Vec::new();
    if chosen.mode == SignerMode::MacosNative {
        for label in [
            "Exact existing local native handle path",
            "Exact matching public file path",
            "Exact CTK identity reference (never a label)",
            "Expected SHA256 public fingerprint",
        ] {
            fields.push(view.ask(label, "")?);
        }
    }
    view.confirm(screens::enrollment_confirmation(&plan))?;
    let native = NativeImport::from_fields(
        fields.first().map(Path::new),
        fields.get(1).map(Path::new),
        fields.get(2).map(String::as_str),
        fields.get(3).map(String::as_str),
    )?;
    let tool = view.selected.tool()?;
    let root = view.selected.sessions();
    let policy = &view.selected.policy;
    let mut session = view.progress("Checking the plan and creating its session…", || {
        workflow::begin_enrollment(&root, &tool, &plan, policy, native.as_ref())
    })?;
    complete(view, &tool, &mut session)
}

/// Enroll every remaining key of a confirmed enrollment and publish it.
#[implements("FR-007-AC-3", "FR-005-AC-16", "FR-012-AC-2", "FR-007-AC-15")]
pub(super) fn complete(
    view: &mut View<'_, '_>,
    tool: &OpenSsh,
    session: &mut Session,
) -> FlowResult<Screen> {
    let policy = &view.selected.policy;
    while workflow::next_step(session) == NextStep::Enroll {
        let attempt = view
            .owner
            .hand_off(|| workflow::enroll_step(session, tool, policy, OperatorAction::Unknown))?;
        if let Some(refusal) = attempt.refusal {
            return Err(refusal.into());
        }
    }
    let enrolled = match workflow::published_enrollment(session)? {
        Some(enrolled) => enrolled,
        None => view.progress(
            "Checking exact public identity and publishing local trust…",
            || workflow::publish_enrollment(session, tool, policy),
        )?,
    };
    let mut sections = vec![field("Principal", enrolled.principal().to_owned())];
    sections.extend(enrolled.keys().iter().map(|key| {
        field(
            &format!("{:?} fingerprint", key.public.role),
            key.public.fingerprint.clone(),
        )
    }));
    sections.push(Section::Note(
        "Declared class is separate from signature evidence.".into(),
    ));
    Ok(screens::result(
        "Signer enrolled",
        sections,
        "Create a request.",
    ))
}

#[cfg(test)]
mod tests {
    use ix_trace_rs::trace;

    use super::*;

    /// The first route is the one a confirmation without a move selects.
    #[test]
    #[trace("FR-015-AC-2", "FR-005-AC-17")]
    fn no_default_route_or_recommendation_takes_the_native_strength_class() {
        use crate::authenticator::AuthenticatorClass as Class;
        let plan = |index: usize| {
            let (_, mode, class) = ROUTES[index];
            route(mode, class).plan("operator").unwrap()
        };
        assert!(plan(0).keys().iter().all(
            |key| key.mode() == SignerMode::Software && key.declared_class() == Class::Software
        ));
        for mode in [
            SignerMode::Software,
            SignerMode::YubikeyTouch,
            SignerMode::YubikeyUv,
            SignerMode::YubikeyNoTouch,
        ] {
            let declared = crate::keys::default_class(mode);
            assert!(!matches!(
                declared,
                Class::MacosSeBiometric | Class::WindowsHelloTpm
            ));
        }
        // Each route of that class says so and brings a companion.
        for index in 0..ROUTES.len() {
            let plan = plan(index);
            let limited = plan.keys().iter().any(|key| {
                key.mode() == SignerMode::MacosNative
                    || key.declared_class() == Class::WindowsHelloTpm
            });
            let statement = plan.statement().join("\n");
            assert_eq!(statement.contains("needs a companion key"), limited);
            assert_eq!(plan.keys().companion().is_some(), limited);
        }
    }
}
