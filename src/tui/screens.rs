// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! What each view shows, built from what the core reports. Every refusal is
//! shown by one function, with its code and failing layer.
use ix_trace_rs::implements;

use super::view::{MenuAction, Screen, ScreenKind, Section, Tone};
use crate::acceptance::AcceptanceVerdict;
use crate::capability::KeyCapability;
use crate::enrollment::{EnrollmentPlan, EnrollmentRoute};
use crate::grading::{Grade, SignatureObservation};
use crate::identity::LocalPolicy;
use crate::keys::{KeyType, SignerMode};
use crate::session::OperatorAction;
use crate::statement::{Purpose, Statement};
use crate::workflow::{
    self, Condition, Refusal, SessionSummary, SetupReport, TrustPreview, TrustedKey,
};
use crate::Error;

pub(super) fn field(label: &str, value: impl Into<String>) -> Section {
    Section::Field {
        label: label.into(),
        value: value.into(),
    }
}
pub(super) fn status(label: &str, value: &str, tone: Tone) -> Section {
    Section::Status {
        label: label.into(),
        value: value.into(),
        tone,
    }
}
#[implements("FR-007-AC-5")]
fn check(label: &str, value: bool) -> Section {
    status(
        label,
        if value { "yes" } else { "no" },
        if value { Tone::Positive } else { Tone::Caution },
    )
}
#[implements("FR-007-AC-5")]
fn observed_flag(label: &str, value: Option<bool>) -> Section {
    match value {
        Some(value) => check(label, value),
        None => status(label, "not observed", Tone::Neutral),
    }
}
/// The one presentation of a refusal.
#[implements("FR-006-AC-10", "FR-007-AC-10")]
pub(super) fn refusal_section(label: &str, refusal: &Refusal) -> Section {
    status(
        label,
        &format!("{}/{}: {}", refusal.code, refusal.layer, refusal.message),
        Tone::Negative,
    )
}
pub(super) fn error_section(label: &str, error: &Error) -> Section {
    refusal_section(label, &Refusal::from(error))
}
/// Closing guidance of a view.
pub(super) fn next_action(text: &str) -> [Section; 2] {
    [
        Section::Heading("NEXT ACTION".into()),
        Section::Text(text.into()),
    ]
}
/// A completed operation.
pub(super) fn result(title: &str, mut sections: Vec<Section>, next: &str) -> Screen {
    sections.extend(next_action(next));
    Screen::new(ScreenKind::Result, title, sections)
}

/// The startup and Back view of the selected policy directory, with the menu
/// entry it suggests.
#[implements("FR-007-AC-9")]
pub(super) fn overview(policy: &LocalPolicy) -> (Screen, MenuAction) {
    let view = |label: &str, value: String, text: &str| {
        Screen::new(
            ScreenKind::Overview,
            "",
            vec![field(label, value), Section::Text(text.into())],
        )
    };
    match workflow::policy_overview(policy) {
        workflow::PolicyOverview::Signer(principal) => (
            view(
                "Configured as",
                principal,
                "Create a request for this configured signer.",
            ),
            MenuAction::CreateRequest,
        ),
        workflow::PolicyOverview::Unconfigured => (
            view(
                "Configured as",
                "Not configured".into(),
                "Set up signing here or import a public enrollment to trust another signer.",
            ),
            MenuAction::Enroll,
        ),
        workflow::PolicyOverview::Verifier(principal) => (
            view("Trusts", principal, "Verify a response from this signer."),
            MenuAction::Verify,
        ),
        workflow::PolicyOverview::Attention(error) => (
            Screen::new(
                ScreenKind::Error,
                "Local policy needs attention",
                vec![
                    error_section("Local policy", &error),
                    Section::Text(
                        "Inspect or repair local policy before creating a request.".into(),
                    ),
                ],
            ),
            MenuAction::Setup,
        ),
    }
}

#[implements("FR-005-AC-6", "FR-005-AC-17", "FR-007-AC-5")]
fn route_row(label: &str, route: &workflow::RouteReport) -> Section {
    let (value, tone) = match route.capability {
        KeyCapability::Available => ("Available", Tone::Neutral),
        KeyCapability::NoFidoProvider => ("No FIDO provider", Tone::Caution),
        KeyCapability::Unsupported => ("Not supported", Tone::Caution),
        KeyCapability::Undetermined => ("Not determined", Tone::Caution),
    };
    status(label, &format!("{value} ({})", route.tier.as_str()), tone)
}

/// Summarize tool support only. Keep platform imports distinct from the
/// identically named security key type checked with the built-in provider.
#[implements("FR-005-AC-1", "FR-007-AC-5", "FR-015-AC-2")]
pub(super) fn setup_summary(report: &SetupReport, mut sections: Vec<Section>) -> Screen {
    use KeyCapability::*;
    let capability = |key_type| {
        report
            .key_types
            .iter()
            .find(|r| r.key_type == key_type)
            .map_or(Undetermined, |r| r.capability)
    };
    let companion = capability(KeyType::COMPANION);
    let support = |label, primary, needs_companion| {
        let (value, tone) = match primary {
            Available if needs_companion => match companion {
                Available => ("Supported with a companion", Tone::Positive),
                Undetermined => ("Companion support unknown", Tone::Neutral),
                Unsupported | NoFidoProvider => ("Needs post-quantum support", Tone::Neutral),
            },
            Available => ("Supported", Tone::Positive),
            NoFidoProvider => ("Needs OpenSSH with FIDO", Tone::Neutral),
            Unsupported => ("Not supported", Tone::Neutral),
            Undetermined => ("Support unknown", Tone::Neutral),
        };
        status(label, value, tone)
    };
    // Either eligible primary type suffices. A missing provider explains
    // more than an unsupported alternative, but never implies a missing device.
    let yubikey = EnrollmentRoute::new(SignerMode::YubikeyTouch)
        .key_types()
        .into_iter()
        .map(capability)
        .max_by_key(|answer| match answer {
            Available => 3,
            NoFidoProvider => 2,
            Undetermined => 1,
            Unsupported => 0,
        })
        .unwrap_or(Undetermined);
    sections.extend([
        Section::Heading("OPENSSH SUPPORT".into()),
        support("Software key", report.software.capability, false),
        support("Post-quantum", companion, false),
        support("YubiKey", yubikey, false),
        if report.macos_native.capability == NoFidoProvider {
            status(
                "macOS identity",
                "Native provider unavailable",
                Tone::Neutral,
            )
        } else {
            support("macOS identity", report.macos_native.capability, true)
        },
        support("Windows Hello", capability(KeyType::EcdsaSk), true),
        Section::Note("\nDevices are checked during setup.".into()),
    ]);
    Screen::new(ScreenKind::Setup, "Signing setup", sections)
}

#[implements("FR-005-AC-6", "FR-005-AC-10", "FR-005-AC-17", "FR-007-AC-5")]
pub(super) fn setup_details(report: &SetupReport) -> Screen {
    let mut screen = Screen::new(
        ScreenKind::Setup,
        "OpenSSH details",
        vec![
            Section::Text("Tool support only. Devices are checked during enrollment.".into()),
            route_row("Software", &report.software),
            route_row("macOS identity", &report.macos_native),
            status(
                "Trusted display",
                if report.trusted_display {
                    "Available"
                } else {
                    "Unavailable"
                },
                Tone::Caution,
            ),
            Section::Heading("SSH-KEYGEN KEY TYPES".into()),
        ],
    );
    screen.sections.extend(
        report
            .key_types
            .iter()
            .map(|route| route_row(route.key_type.keygen_name(), route)),
    );
    // Each distinct thing a refused route lacks, once.
    let mut reasons: Vec<&str> = Vec::new();
    for route in std::iter::once(&report.software)
        .chain(&report.key_types)
        .chain(std::iter::once(&report.macos_native))
    {
        if let Some(reason) = route
            .reason
            .as_ref()
            .map(|refusal| refusal.message.as_str())
        {
            if !reasons.contains(&reason) {
                reasons.push(reason);
            }
        }
    }
    screen.sections.extend(
        reasons
            .into_iter()
            .map(|reason| Section::Note(reason.into())),
    );
    screen
        .sections
        .push(Section::Note(report.macos_native_requires.into()));
    screen.sections.push(Section::Note(format!(
        "OpenSSH  {}\nTool     {}",
        report.openssh_version,
        report.keygen.display()
    )));
    screen
}

/// Static handoff. Leave room for the child's own prompts and retries.
#[implements("FR-007-AC-3", "FR-007-AC-4", "FR-007-AC-6")]
pub(super) fn prompt(heading: &str, exact: Option<&str>, color: bool) -> crate::Result<()> {
    use crossterm::style::{Color, Stylize};
    use std::io::{self, Write};
    let write = || -> io::Result<()> {
        let mut output = io::stdout().lock();
        if let Some(request) = exact {
            writeln!(output, "{request}")?;
        }
        writeln!(
            output,
            " A passphrase protects the file. A PIN or biometric verifies you."
        )?;
        writeln!(
            output,
            " Touch confirms presence. OpenSSH hides typed secrets.\n"
        )?;
        // A full request can scroll a small terminal. Keep the key and action
        // next to the child prompt, after all variable-length content.
        if color {
            writeln!(output, " {}\n", heading.with(Color::AnsiValue(117)).bold())?;
        } else {
            writeln!(output, " {heading}\n")?;
        }
        output.flush()
    };
    write().map_err(super::owner::terminal_error)
}

#[implements("FR-007-AC-3", "FR-007-AC-4")]
pub(super) fn prompt_heading(action: &str, summary: &SessionSummary) -> String {
    let key = summary
        .role
        .map(|role| format!("  /  {role:?} key"))
        .unwrap_or_default();
    format!("S I G N E T  /  {action}{key}  /  OpenSSH")
}

#[implements("FR-007-AC-5", "FR-007-AC-11")]
pub(super) fn request_summary(statement: &Statement) -> Vec<Section> {
    let fields = statement.fields();
    let (purpose, first, second) = match &fields.purpose {
        Purpose::EaApproval {
            repository,
            record_id,
        } => (
            "EA approval",
            field("Repository", repository),
            field("Record", record_id),
        ),
        Purpose::ManualAttestation {
            criterion,
            record_id,
        } => (
            "Manual attestation",
            field("Criterion", criterion),
            field("Record", record_id),
        ),
        Purpose::CliApproval {
            command,
            working_directory,
        } => (
            "CLI command",
            field("Command", command),
            field("Directory", working_directory),
        ),
        Purpose::RelayInstruction {
            destination,
            instruction,
        } => (
            "Relay instruction",
            field("Destination", destination),
            field("Instruction", instruction),
        ),
    };
    vec![
        field("Purpose", purpose),
        first,
        second,
        field("Signer name", &fields.principal),
        field("Audience", &fields.audience),
    ]
}

#[implements("FR-007-AC-5", "FR-017-AC-6")]
pub(super) fn report(
    verdict: &AcceptanceVerdict,
    statement: &Statement,
    receipt: workflow::Receipt,
) -> Screen {
    let (title, guide) = if verdict.accepted() {
        (
            "Response accepted",
            if statement.fields().purpose.single_use() {
                "This single-use request has been consumed."
            } else {
                "This purpose permits repeated verification."
            },
        )
    } else if verdict.grade() == Grade::Approved {
        (
            "Passed current policy",
            "Check only. No acceptance recorded or single use consumed.",
        )
    } else {
        match verdict.grade() {
            Grade::Incomplete => (
                "Missing signature",
                "Ask the signer for a response containing every required signature.",
            ),
            Grade::Untrusted => (
                "Signer is not trusted",
                "Check the expected signer and public enrollment independently.",
            ),
            Grade::PresenceMissing => (
                "Device evidence missing",
                "The primary signature lacks required presence or verification.",
            ),
            _ => (
                "Response failed verification",
                "Review the failing check before requesting a new response.",
            ),
        }
    };
    let mut sections = vec![Section::Text(guide.into())];
    sections.extend(request_summary(statement));
    sections.push(field(
        "Operation",
        if receipt == workflow::Receipt::Accept {
            "Accept if approved"
        } else {
            "Check only"
        },
    ));
    sections.push(field(
        "Time window",
        if verdict.window_open() {
            "Open"
        } else {
            "Closed"
        },
    ));
    for sig in verdict.signatures() {
        let (result, tone) = if !sig.present {
            ("Missing", Tone::Negative)
        } else if !sig.signature_valid {
            ("Invalid signature", Tone::Negative)
        } else if !sig.key_type_matches {
            ("Key type mismatch", Tone::Negative)
        } else if !sig.principal_trusted {
            ("Untrusted key", Tone::Negative)
        } else if !sig.required_flags_met {
            ("Required device flags missing", Tone::Negative)
        } else {
            ("Valid · trusted · type matches", Tone::Positive)
        };
        sections.push(status(&format!("{:?} signature", sig.role), result, tone));
    }
    if let Some(error) = verdict.refusal() {
        sections.push(error_section("Reason", &error));
    }
    sections.push(Section::Note("F2  Show evidence and exact request".into()));
    Screen::new(ScreenKind::Evidence, title, sections)
}

/// The receiver's independent facts about one response.
#[implements("FR-007-AC-5")]
fn verification_facts(
    accepted: bool,
    grade: Grade,
    signatures: &[SignatureObservation],
    display_digest_bound: bool,
    trusted_display: bool,
) -> Vec<Section> {
    let mut sections = vec![
        Section::Heading("INDEPENDENT CHECKS".into()),
        check("Accepted", accepted),
        status(
            "Grade",
            &format!("{grade:?}"),
            if grade == Grade::Approved {
                Tone::Positive
            } else {
                Tone::Caution
            },
        ),
    ];
    for signature in signatures {
        sections.extend([
            Section::Heading(format!("{:?} SIGNATURE", signature.role).to_uppercase()),
            check("Present", signature.present),
            check("Signature valid", signature.signature_valid),
            check("Principal trusted", signature.principal_trusted),
            check("Key type matches", signature.key_type_matches),
            observed_flag("User presence (UP)", signature.user_present),
            observed_flag("User verification (UV)", signature.user_verified),
        ]);
    }
    sections.extend([
        check("Display digest bound", display_digest_bound),
        check("Trusted display available", trusted_display),
    ]);
    sections
}
#[implements("FR-007-AC-5", "FR-006-AC-10")]
pub(super) fn verification_screen(verdict: &AcceptanceVerdict) -> Screen {
    let mut sections = verification_facts(
        verdict.accepted(),
        verdict.grade(),
        verdict.signatures(),
        verdict.display_digest_bound(),
        verdict.trusted_display(),
    );
    if let Some(refusal) = verdict.refusal() {
        sections.push(error_section("Refusal", &refusal));
    }
    Screen::new(ScreenKind::Evidence, "Response verification", sections)
}

/// A saved session's public facts.
#[implements("FR-007-AC-5", "FR-007-AC-10")]
pub(super) fn session_sections(summary: &SessionSummary, refusal: Option<&Error>) -> Vec<Section> {
    let tone = match summary.condition() {
        Condition::Done => Tone::Positive,
        Condition::Failed => Tone::Negative,
        Condition::Uncertain => Tone::Caution,
        Condition::Open => Tone::Neutral,
    };
    let mut sections = vec![
        field("Kind", summary.kind_name()),
        status("Stage", summary.stage_name(), tone),
        field(
            "Your note",
            match summary.operator_action {
                OperatorAction::Unknown => "No note",
                OperatorAction::Confirmed => "Completed the interaction",
                OperatorAction::CancelAttempted => "Tried to cancel",
            },
        ),
        field("Session ID", summary.session_id.to_string()),
    ];
    if let Some(refusal) = refusal {
        sections.push(error_section("Observation", refusal));
    }
    sections.extend(next_action(summary.next_action));
    sections
}
pub(super) fn session_screen(summary: &SessionSummary, refusal: Option<&Error>) -> Screen {
    Screen::new(
        ScreenKind::Session,
        "Saved operation",
        session_sections(summary, refusal),
    )
}

#[implements("FR-007-AC-4", "FR-007-AC-5", "FR-007-AC-6")]
pub(super) fn signing_confirmation(text: &str) -> Screen {
    Screen::choice(
        ScreenKind::Confirm,
        "Review the exact request",
        vec![
            Section::Heading("EXACT REQUEST".into()),
            Section::ExactText(text.into()),
            Section::Note("OpenSSH hides typed input. Touch is a separate physical action.".into()),
        ],
        &["Sign this exact request", "Back"],
    )
}

const HANDOFF_NOTE: &str =
    "OpenSSH will own the terminal. Its file-passphrase and FIDO PIN prompts do not echo. \
     Touch is a separate physical action.";

/// What the operator confirms before any key of the plan is created.
#[implements("FR-005-AC-17", "FR-007-AC-5")]
pub(super) fn enrollment_confirmation(plan: &EnrollmentPlan) -> Screen {
    let mut sections = vec![field("Signer name", plan.principal())];
    sections.extend(plan.statement().into_iter().map(Section::Text));
    sections.push(Section::Note(HANDOFF_NOTE.into()));
    Screen::choice(
        ScreenKind::Confirm,
        "Review signer setup",
        sections,
        &["Continue to OpenSSH", "Edit setup"],
    )
}
/// A confirmation that gives OpenSSH the terminal.
pub(super) fn handoff_choice(sections: Vec<Section>) -> Screen {
    Screen::choice(
        ScreenKind::Confirm,
        "Continue to OpenSSH",
        sections,
        &["Continue to OpenSSH", "Back"],
    )
}
/// A saved enrollment about to be continued.
pub(super) fn continuation_confirmation(summary: &SessionSummary) -> Screen {
    let mut sections = session_sections(summary, None);
    sections.push(Section::Note(HANDOFF_NOTE.into()));
    handoff_choice(sections)
}

#[implements("FR-014-AC-5", "FR-007-AC-5")]
fn trusted_key(key: &TrustedKey) -> [Section; 6] {
    [
        Section::Heading(format!("{:?} KEY", key.role).to_uppercase()),
        field("Fingerprint", key.fingerprint.clone()),
        field("Mode", key.mode.as_str()),
        field(
            "Type and tier",
            format!("{} ({})", key.key_type.keygen_name(), key.tier.as_str()),
        ),
        field("Declared class", key.declared_class.as_str()),
        Section::Note(key.promise.clone()),
    ]
}
/// Who and what an import would trust.
#[implements("FR-014-AC-5")]
pub(super) fn trust_sections(preview: &TrustPreview) -> Vec<Section> {
    std::iter::once(field("Signer name", preview.principal.clone()))
        .chain(preview.keys.iter().flat_map(trusted_key))
        .collect()
}

#[cfg(test)]
mod tests {
    use ix_trace_rs::trace;

    use super::*;
    use crate::keys::KeyRole;
    use crate::openssh::Flags;

    fn sample_report() -> SetupReport {
        let route = |key_type: KeyType, capability, reason: Option<&str>| workflow::RouteReport {
            mode: SignerMode::Software,
            key_type,
            tier: key_type.tier(),
            capability,
            reason: reason.map(|message| Refusal {
                code: "unavailable",
                layer: "tool",
                message: message.to_owned(),
            }),
        };
        SetupReport {
            keygen: "/preview/keygen".into(),
            openssh_version: "preview-version".into(),
            software: route(KeyType::Ed25519, KeyCapability::Available, None),
            key_types: vec![
                route(
                    KeyType::Ed25519Sk,
                    KeyCapability::NoFidoProvider,
                    Some("missing provider"),
                ),
                route(KeyType::Ecdsa384Sk, KeyCapability::Unsupported, None),
                route(KeyType::Mldsa44Ed25519, KeyCapability::Undetermined, None),
                route(KeyType::EcdsaSk, KeyCapability::NoFidoProvider, None),
                route(KeyType::Mldsa87P384, KeyCapability::Unsupported, None),
            ],
            macos_native: route(
                KeyType::EcdsaSk,
                KeyCapability::NoFidoProvider,
                Some("missing provider"),
            ),
            macos_native_requires: "needs a companion",
            trusted_display: false,
            next_action: "unused upstream explanation",
        }
    }

    #[test]
    #[trace("FR-005-AC-6", "FR-005-AC-10", "FR-005-AC-17", "FR-007-AC-5")]
    fn setup_states_do_not_claim_security_key_presence_or_native_enrollment() {
        let screen = setup_details(&sample_report());
        for (label, value, tone) in [
            ("Software", "Available (classical_256)", Tone::Neutral),
            (
                "macOS identity",
                "No FIDO provider (classical_256)",
                Tone::Caution,
            ),
            (
                "ed25519-sk",
                "No FIDO provider (classical_256)",
                Tone::Caution,
            ),
            (
                "ecdsa384-sk",
                "Not supported (classical_384)",
                Tone::Caution,
            ),
            (
                "mldsa44-ed25519",
                "Not determined (post_quantum_dual)",
                Tone::Caution,
            ),
        ] {
            assert!(screen.sections.contains(&status(label, value, tone)));
        }
        let notes = |text: &str| {
            screen
                .sections
                .iter()
                .filter(|section| matches!(section, Section::Note(v) if v == text))
                .count()
        };
        assert_eq!(notes("missing provider"), 1);
        assert_eq!(notes("needs a companion"), 1);
    }

    #[test]
    #[trace("FR-005-AC-1", "FR-007-AC-5", "FR-015-AC-2")]
    fn every_support_summary_respects_companions_and_distinct_providers() {
        use KeyCapability::*;
        let states = [Available, Unsupported, Undetermined, NoFidoProvider];
        let mut report = sample_report();
        // Vary all six observations independently, including refused and
        // inconclusive probes. ML-DSA-87 can never replace the companion.
        for mut n in 0..4usize.pow(6) {
            let [software, touch, strong, companion, hello, native] = std::array::from_fn(|_| {
                let answer = states[n % 4];
                n /= 4;
                answer
            });
            report.software.capability = software;
            report.macos_native.capability = native;
            for route in &mut report.key_types {
                route.capability = match route.key_type {
                    KeyType::Ed25519Sk => touch,
                    KeyType::Ecdsa384Sk => strong,
                    KeyType::EcdsaSk => hello,
                    KeyType::Mldsa44Ed25519 => companion,
                    KeyType::Mldsa87P384 => Available,
                    _ => unreachable!(),
                };
            }
            let screen = setup_summary(&report, vec![]);
            for (name, supported) in [
                ("Software key", software == Available),
                ("Post-quantum", companion == Available),
                ("YubiKey", touch == Available || strong == Available),
                (
                    "macOS identity",
                    native == Available && companion == Available,
                ),
                (
                    "Windows Hello",
                    hello == Available && companion == Available,
                ),
            ] {
                let (value, tone) = screen
                    .sections
                    .iter()
                    .find_map(|section| match section {
                        Section::Status { label, value, tone } if label == name => {
                            Some((value, *tone))
                        }
                        _ => None,
                    })
                    .unwrap();
                assert_eq!(tone == Tone::Positive, supported, "{name} {report:?}");
                assert_eq!(
                    value.starts_with("Supported"),
                    supported,
                    "{name} {report:?}"
                );
            }
        }
    }

    #[test]
    #[trace("FR-005-AC-1", "FR-007-AC-5", "FR-015-AC-2")]
    fn macos_without_a_companion_explains_why_only_software_is_supported() {
        let mut report = sample_report();
        report.macos_native.capability = KeyCapability::Available;
        report.macos_native.reason = None;
        report
            .key_types
            .iter_mut()
            .find(|r| r.key_type == KeyType::COMPANION)
            .unwrap()
            .capability = KeyCapability::Unsupported;
        let screen = setup_summary(&report, vec![]);
        assert!(screen
            .sections
            .contains(&status("Software key", "Supported", Tone::Positive)));
        for (name, reason) in [
            ("YubiKey", "Needs OpenSSH with FIDO"),
            ("macOS identity", "Needs post-quantum support"),
            ("Windows Hello", "Needs OpenSSH with FIDO"),
            ("Post-quantum", "Not supported"),
        ] {
            assert!(screen
                .sections
                .contains(&status(name, reason, Tone::Neutral)));
        }
    }

    #[test]
    #[trace("FR-007-AC-5")]
    fn evidence_tones_follow_independent_typed_facts() {
        let observation = SignatureObservation {
            role: KeyRole::Primary,
            present: true,
            signature_valid: true,
            principal_trusted: false,
            fingerprint: Some("accepted trusted error".into()),
            observed_key_type: Some(KeyType::Ed25519),
            enrolled_key_type: KeyType::Ed25519,
            key_type_matches: true,
            tier: None,
            type_accepted: true,
            flags: Flags::default(),
            user_present: None,
            user_verified: Some(false),
            required_flags_met: true,
            declared_class: crate::openssh::AuthenticatorClass::Software,
        };
        let sections = verification_facts(false, Grade::Untrusted, &[observation], false, false);
        let facts: Vec<_> = sections
            .iter()
            .filter_map(|section| match section {
                Section::Status { label, tone, value } => {
                    Some((label.as_str(), *tone, value.as_str()))
                }
                _ => None,
            })
            .collect();
        assert!(facts.contains(&("Accepted", Tone::Caution, "no")));
        assert!(facts.contains(&("Signature valid", Tone::Positive, "yes")));
        assert!(facts.contains(&("Principal trusted", Tone::Caution, "no")));
        assert!(facts.contains(&("User presence (UP)", Tone::Neutral, "not observed")));
        assert!(facts.contains(&("User verification (UV)", Tone::Caution, "no")));
        // Both come from the verdict, not from the view.
        assert!(facts.contains(&("Display digest bound", Tone::Caution, "no")));
        assert!(facts.contains(&("Trusted display available", Tone::Caution, "no")));
    }
}
