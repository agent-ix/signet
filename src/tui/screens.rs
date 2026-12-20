// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! What each view shows, built from what the core reports. Every refusal is
//! shown by one function, with its code and failing layer.
use ix_trace_rs::implements;

use super::host::{Observations, Platform, Usb};
use super::view::{MenuAction, Screen, ScreenKind, Section, Tone};
use crate::acceptance::AcceptanceVerdict;
use crate::capability::{KeyCapability, ProviderFact};
use crate::enrollment::{EnrollmentPlan, EnrollmentRoute};
use crate::grading::{Grade, SignatureObservation};
use crate::identity::LocalPolicy;
use crate::keys::{KeyType, SignerMode};
use crate::session::OperatorAction;
use crate::statement::{Purpose, Statement};
use crate::workflow::{
    self, Condition, LocalVerification, Probe, Refusal, SessionSummary, SetupReport, TrustPreview,
    TrustedKey,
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
                "Create a request or press M to manage your keys.",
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

pub(super) const COMPANION_NOTE: &str = "This platform key is tier classical_256. It needs a post-quantum companion key. Without both signatures the set is incomplete. A verifier may require a signature stronger than 256 bits.";

#[implements("FR-007-AC-16")]
fn version(text: &str) -> Option<&str> {
    let number = text
        .strip_prefix("OpenSSH_for_Windows_")
        .or_else(|| text.strip_prefix("OpenSSH_"))?
        .split([',', ' '])
        .next()?;
    (number.starts_with(|c: char| c.is_ascii_digit())
        && number.len() <= 24
        && number
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.'))
    .then_some(number)
}

#[implements("FR-007-AC-16")]
fn host_rows(report: &SetupReport, host: &Observations) -> [Section; 5] {
    let title = match host.platform {
        Platform::Mac => "THIS MAC",
        Platform::Windows => "WINDOWS",
        Platform::Linux => "LINUX",
        Platform::Other => "THIS COMPUTER",
    };
    let device = match host.usb {
        #[cfg(any(target_os = "macos", target_os = "linux", test))]
        Usb::YubiKeyFido => status("YubiKey", "USB connected · FIDO advertised", Tone::Positive),
        #[cfg(any(target_os = "macos", target_os = "linux", test))]
        Usb::YubiKey => status("YubiKey", "USB connected", Tone::Positive),
        Usb::Yubico => status("Yubico USB", "Connected · model unknown", Tone::Neutral),
        Usb::Absent => status("YubiKey", "Not detected on USB", Tone::Negative),
        Usb::Unknown => status("YubiKey", "USB scan unavailable", Tone::Caution),
    };
    let openssh = match version(&report.openssh_version) {
        Some(number) => status("OpenSSH", number, Tone::Positive),
        None => status("OpenSSH", "Version unknown", Tone::Caution),
    };
    let (value, tone) = match host.provider {
        ProviderFact::BuiltIn => ("Built in · helper working", Tone::Positive),
        ProviderFact::ExternalOnly => ("Not built into this OpenSSH", Tone::Negative),
        ProviderFact::HelperBroken => ("Helper failed to load", Tone::Negative),
        ProviderFact::HelperNotFound => ("Helper not found", Tone::Caution),
        ProviderFact::Unanswered => ("Could not verify", Tone::Caution),
    };
    [
        Section::Heading(title.into()),
        device,
        openssh,
        status("FIDO provider", value, tone),
        field("Using", report.keygen.display().to_string()),
    ]
}

#[implements("FR-018-AC-1", "FR-018-AC-16")]
fn observation(label: &str, probe: Probe, available: &str) -> Section {
    let (text, tone) = match probe {
        Probe::Available => (available, Tone::Positive),
        Probe::Absent => ("Not detected", Tone::Negative),
        Probe::Disabled => ("Disabled by policy", Tone::Negative),
        Probe::Busy => ("Busy · check again", Tone::Caution),
        Probe::NotConfigured => ("Set up in Windows sign-in options", Tone::Negative),
        Probe::Unknown => ("Could not check", Tone::Caution),
    };
    status(label, text, tone)
}

#[implements("FR-018-AC-1", "FR-018-AC-15", "FR-018-AC-16")]
fn local_checks(
    sections: &mut Vec<Section>,
    platform: Platform,
    checks: Option<LocalVerification>,
) {
    match platform {
        Platform::Windows => {
            let hello = match checks {
                Some(LocalVerification::Windows { hello }) => hello,
                _ => Probe::Unknown,
            };
            sections.push(observation(
                "Windows Hello",
                hello,
                "Account verification available",
            ));
        }
        Platform::Linux => {
            let (reader, tpm) = match checks {
                Some(LocalVerification::Linux { fingerprint, tpm }) => (fingerprint, tpm),
                _ => (Probe::Unknown, Probe::Unknown),
            };
            sections.push(observation(
                "Fingerprint",
                reader,
                "Reader detected by fprintd",
            ));
            sections.push(observation("TPM", tpm, "Resource manager detected"));
        }
        Platform::Mac | Platform::Other => {}
    }
}

/// Summarize tool support only. Keep platform imports distinct from the
/// identically named security key type checked with the built-in provider.
#[implements(
    "FR-005-AC-1",
    "FR-007-AC-5",
    "FR-007-AC-16",
    "FR-015-AC-2",
    "FR-018-AC-1",
    "FR-018-AC-19"
)]
pub(super) fn setup_summary(
    report: &SetupReport,
    host: &Observations,
    mut sections: Vec<Section>,
) -> Screen {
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
                Undetermined => ("Companion support unknown", Tone::Caution),
                Unsupported | NoFidoProvider => ("Needs post-quantum support", Tone::Negative),
            },
            Available => ("Supported", Tone::Positive),
            NoFidoProvider => ("Needs a FIDO provider", Tone::Negative),
            Unsupported => ("Not supported", Tone::Negative),
            Undetermined => ("Support unknown", Tone::Caution),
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
    sections.extend(host_rows(report, host));
    local_checks(&mut sections, host.platform, report.local_verification);
    if report.storage_refusal.is_some() {
        sections.push(status(
            "Local signing",
            "Blocked · private storage unavailable",
            Tone::Negative,
        ));
    }
    sections.extend([
        Section::Heading(
            if report.storage_refusal.is_some() {
                "\nOPENSSH CAPABILITIES"
            } else {
                "\nSIGNING OPTIONS"
            }
            .into(),
        ),
        support("Software key", report.software.capability, false),
        support("YubiKey signing", yubikey, false),
        support("Post-quantum", companion, false),
    ]);
    match host.platform {
        Platform::Mac if report.macos_native.capability == NoFidoProvider => sections.push(status(
            "macOS identity",
            "Native provider unavailable",
            Tone::Negative,
        )),
        Platform::Mac => sections.push(support(
            "macOS identity",
            report.macos_native.capability,
            true,
        )),
        Platform::Windows | Platform::Linux
            if report.platform_signer.as_ref().is_some_and(|route| {
                route.capability == KeyCapability::Available
                    && matches!(
                        (host.platform, route.mode),
                        (Platform::Windows, SignerMode::WindowsHello)
                            | (Platform::Linux, SignerMode::LinuxFingerprint)
                    )
            }) =>
        {
            sections.push(support(
                if host.platform == Platform::Windows {
                    "Hello signing"
                } else {
                    "Fingerprint key"
                },
                companion,
                true,
            ));
        }
        Platform::Windows => sections.push(status(
            "Hello signing",
            "Native signing unavailable",
            Tone::Negative,
        )),
        Platform::Linux => sections.push(status(
            "Fingerprint key",
            "Native signing unavailable",
            Tone::Negative,
        )),
        Platform::Other => {}
    }
    Screen::new(ScreenKind::Setup, "Signing setup", sections)
}

#[implements(
    "FR-005-AC-6",
    "FR-005-AC-10",
    "FR-005-AC-17",
    "FR-007-AC-5",
    "FR-007-AC-16",
    "FR-018-AC-15"
)]
pub(super) fn setup_details(report: &SetupReport, platform: Platform) -> Screen {
    let mut screen = Screen::new(
        ScreenKind::Setup,
        "OpenSSH details",
        vec![
            Section::Text(
                "USB presence alone does not verify a security key. Enrollment checks the device."
                    .into(),
            ),
            route_row("Software", &report.software),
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
    if platform == Platform::Mac {
        screen
            .sections
            .insert(2, route_row("macOS identity", &report.macos_native));
    }
    if let Some(route) = &report.platform_signer {
        screen.sections.insert(2, route_row("Platform key", route));
    }
    let advice = match platform {
        Platform::Windows => Some("Windows Hello can use a PIN, fingerprint or face. Choose Windows Hello for platform verification. Enter your PIN only in the Windows dialog. The signature cannot identify your gesture."),
        Platform::Linux => Some("Only a running fprintd service is queried. Reader and TPM detection do not establish enrollment or signing access. Enable the Signet broker socket and enroll a finger in system settings. A verifier sees only the ECDSA signature."),
        Platform::Mac | Platform::Other => None,
    };
    if let Some(text) = advice {
        screen.sections.insert(1, Section::Note(text.into()));
    }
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
        .chain((platform == Platform::Mac).then_some(&report.macos_native))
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
    if matches!(platform, Platform::Mac | Platform::Windows) {
        screen.sections.push(Section::Note(COMPANION_NOTE.into()));
    }
    screen.sections.push(Section::Note(format!(
        "OpenSSH  {}\nTool     {}",
        report.openssh_version,
        report.keygen.display()
    )));
    screen
}

/// Public presentation facts only. OpenSSH owns all credential input.
pub(super) struct KeyStep {
    pub mode: SignerMode,
    pub declared_class: crate::authenticator::AuthenticatorClass,
    pub number: usize,
    pub count: usize,
    pub enrolling: bool,
}

impl KeyStep {
    #[implements("FR-007-AC-4", "FR-007-AC-18")]
    pub(super) fn instruction(&self) -> &'static str {
        use SignerMode::*;
        match self.mode {
            Software if self.enrolling => {
                "Choose a passphrase to protect this key. Enter it twice."
            }
            Software => "Unlock this key with the passphrase you chose during setup.",
            YubikeyUv if self.declared_class == crate::authenticator::AuthenticatorClass::WindowsHelloTpm =>
                "Use your Windows PIN only in Windows Hello. Never type it into OpenSSH.",
            YubikeyTouch | YubikeyUv | YubikeyNoTouch if self.enrolling => {
                "Use the device PIN if asked. Touch when prompted. A passphrase locks the local file."
            }
            YubikeyTouch => "Unlock the key file if prompted. Touch the flashing sensor to confirm presence.",
            YubikeyUv => {
                "Verify with your device PIN or biometric. Touch the sensor when it flashes."
            }
            YubikeyNoTouch => "This key can sign without a touch. Unlock the local file if asked.",
            MacosNative => "Use the macOS prompt to authorize this key.",
            WindowsHello | LinuxFingerprint => {
                crate::native::instruction(self.mode).unwrap_or_default()
            }
        }
    }

    #[implements("FR-007-AC-18")]
    fn title(&self) -> &'static str {
        use SignerMode::*;
        match self.mode {
            Software if self.enrolling => "Protect your key",
            Software if self.count > 1 => "Unlock companion key",
            Software => "Unlock signing key",
            MacosNative => "Authorize on this Mac",
            WindowsHello => "Windows Hello",
            LinuxFingerprint => "Verify your fingerprint",
            _ if self.enrolling => "Register security key",
            YubikeyTouch => "Touch your security key",
            YubikeyUv => "Verify on your security key",
            YubikeyNoTouch => "Use your security key",
        }
    }
}

/// Paint the prompt surface before the child starts. Keep the inherited TTY
/// unfiltered, including wrapped prompts and retries. No input or output proxy.
#[implements("FR-007-AC-3", "FR-007-AC-4", "FR-007-AC-6", "FR-007-AC-18")]
pub(super) fn prompt(
    heading: &str,
    exact: Option<&str>,
    color: bool,
    step: &KeyStep,
) -> crate::Result<()> {
    use std::io::{self, Write};
    let write = || -> io::Result<()> {
        let mut output = io::stdout().lock();
        let (width, height) = crossterm::terminal::size().unwrap_or((80, 24));
        let band = |s: &str| {
            if color {
                format!("{s}\x1b[K")
            } else {
                String::new()
            }
        };
        let reset = if color { "\x1b[0m" } else { "" };
        let bar = band("\x1b[48;2;23;32;40m\x1b[38;2;188;206;224m");
        let accent = band("\x1b[48;2;25;51;47m\x1b[38;2;121;229;192m");
        let hint = band("\x1b[48;2;24;37;51m\x1b[38;2;189;215;239m");
        if let Some(request) = exact {
            writeln!(output, "{bar} EXACT REQUEST{reset}")?;
            writeln!(output, "{request}")?;
        }
        let compact = width < 72 || height < 18;
        if !compact {
            writeln!(output)?;
            if step.count > 1 {
                let (first, last) = if step.number == 1 {
                    ("◆ Companion", "○ Primary")
                } else {
                    ("✓ Companion", "◆ Primary")
                };
                writeln!(
                    output,
                    "{bar}  {first}     ───     {last}     ───     ○ Result{reset}"
                )?;
            }
        }
        writeln!(output, "{bar} {heading}{reset}")?;
        writeln!(
            output,
            "{accent} ›  {} / {}    {}{reset}",
            step.number,
            step.count,
            step.title()
        )?;
        writeln!(output, "{hint} {}{reset}", step.instruction())?;
        if !step.mode.platform_key() {
            writeln!(output, "{hint} OpenSSH hides typed secrets.{reset}")?;
            if color {
                // Reserve space below the cursor without scroll regions, so a
                // retry or resize cannot trap the child inside a clipped box.
                let input = band("\x1b[48;2;29;44;52m\x1b[38;2;232;239;246m");
                let edge = "\x1b[38;2;121;229;192m";
                let focus = format!("{input}{edge}▎  \x1b[38;2;232;239;246m");
                if !compact {
                    // Keep the real cursor and the child's live prompts inside
                    // the shaded field. No scroll margins or intercepted input.
                    writeln!(output, "{focus}{reset}")?;
                    writeln!(output, "{input}")?;
                    writeln!(output, "{input}")?;
                    writeln!(output, "{input}")?;
                    write!(
                        output,
                        "{bar} Enter  Submit if prompted       Ctrl+C  Cancel{reset}\x1b[4A\r"
                    )?;
                }
                write!(output, "{focus}")?;
            }
        }
        output.flush()
    };
    write().map_err(super::owner::terminal_error)
}

#[implements("FR-007-AC-3", "FR-007-AC-4", "FR-018-AC-15")]
pub(super) fn prompt_heading(action: &str, summary: &SessionSummary, mode: SignerMode) -> String {
    let key = summary
        .role
        .map(|role| format!("  /  {role:?} key"))
        .unwrap_or_default();
    let provider = match mode {
        SignerMode::WindowsHello => "Windows Hello",
        SignerMode::LinuxFingerprint => "Fingerprint · Linux TPM",
        _ => "OpenSSH",
    };
    format!("S I G N E T  /  {action}{key}  /  {provider}")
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
        ],
        &["Sign this exact request", "Back"],
    )
}

const HANDOFF_NOTE: &str =
    "A passphrase locks the local key file. Use your device PIN only at a PIN prompt.";

/// What the operator confirms before any key of the plan is created.
#[implements("FR-005-AC-17", "FR-007-AC-5", "FR-018-AC-2")]
pub(super) fn enrollment_confirmation(plan: &EnrollmentPlan) -> Screen {
    let mut sections = vec![field("Signer name", plan.principal())];
    for key in plan.keys().iter() {
        sections.push(Section::Heading(format!("{:?} key", key.role())));
        sections.push(field("Method", key.mode().as_str().replace('_', " ")));
        sections.push(field(
            "Declared class",
            key.declared_class().as_str().replace('_', " "),
        ));
        sections.push(Section::Text(format!(
            "  key type {}, tier {}",
            key.key_type().keygen_name(),
            key.key_type().tier().as_str().replace('_', " ")
        )));
    }
    // Retain platform-specific qualification and companion disclosures.
    sections.extend(
        plan.statement()
            .into_iter()
            .skip(plan.keys().iter().count())
            .map(Section::Note),
    );
    let note=match plan.keys().primary().mode() {
        SignerMode::LinuxFingerprint=>"Protect the companion with an OpenSSH passphrase first. Then scan your finger. The signature proves use of the enrolled key only.",
        SignerMode::WindowsHello=>"Protect the companion with an OpenSSH passphrase first. Then approve in Windows Hello with your PIN, face or fingerprint.",
        SignerMode::Software=>"Choose a passphrase to protect the new key file.",
        SignerMode::YubikeyUv if plan.keys().primary().declared_class() == crate::authenticator::AuthenticatorClass::WindowsHelloTpm => "Enter your Windows PIN only in Windows Hello. Never type it into OpenSSH.",
        _=>HANDOFF_NOTE,
    };
    sections.push(Section::Note(note.into()));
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
pub(super) mod tests {
    use ix_trace_rs::trace;

    use super::*;
    use crate::keys::KeyRole;
    use crate::openssh::Flags;

    #[test]
    #[trace("FR-007-AC-18")]
    fn windows_declaration_never_directs_a_windows_pin_to_openssh() {
        for enrolling in [true, false] {
            let step = KeyStep {
                mode: SignerMode::YubikeyUv,
                declared_class: crate::authenticator::AuthenticatorClass::WindowsHelloTpm,
                number: 2,
                count: 2,
                enrolling,
            };
            assert!(step.instruction().contains("only in Windows Hello"));
            assert!(step.instruction().contains("Never type it into OpenSSH"));
        }
    }

    fn host(platform: Platform) -> Observations {
        Observations {
            platform,
            usb: Usb::Absent,
            provider: ProviderFact::ExternalOnly,
        }
    }

    pub(in crate::tui) fn sample_report() -> SetupReport {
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
            platform_signer: None,
            storage_refusal: None,
            local_verification: None,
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
        let screen = setup_details(&sample_report(), Platform::Mac);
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
        assert_eq!(notes(COMPANION_NOTE), 1);
    }

    #[test]
    #[trace(
        "FR-005-AC-1",
        "FR-007-AC-5",
        "FR-007-AC-16",
        "FR-015-AC-2",
        "FR-018-AC-1"
    )]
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
            for platform in [Platform::Mac, Platform::Windows, Platform::Linux] {
                let screen = setup_summary(&report, &host(platform), vec![]);
                for (name, supported) in [
                    ("Software key", software == Available),
                    ("Post-quantum", companion == Available),
                    ("YubiKey signing", touch == Available || strong == Available),
                    (
                        "macOS identity",
                        native == Available && companion == Available,
                    ),
                    ("Windows Hello", false),
                    ("Hello signing", false),
                ] {
                    let found = screen.sections.iter().find_map(|section| match section {
                        Section::Status { label, value, tone } if label == name => {
                            Some((value, *tone))
                        }
                        _ => None,
                    });
                    if (name == "macOS identity" && platform != Platform::Mac)
                        || (matches!(name, "Windows Hello" | "Hello signing")
                            && platform != Platform::Windows)
                    {
                        assert!(found.is_none());
                        continue;
                    }
                    let (value, tone) = found.unwrap();
                    assert_eq!(tone == Tone::Positive, supported, "{name} {report:?}");
                    assert_eq!(
                        value.starts_with("Supported"),
                        supported,
                        "{name} {report:?}"
                    );
                }
            }
        }
    }

    #[test]
    #[trace("FR-018-AC-1", "FR-018-AC-15", "FR-018-AC-16", "FR-018-AC-19")]
    fn account_and_reader_visibility_cannot_authorize_platform_signing() {
        let mut report = sample_report();
        report.storage_refusal = Some(Refusal {
            code: "unqualified",
            layer: "session",
            message: "Unavailable".into(),
        });
        for (probe, tone, value) in [
            (
                Probe::Available,
                Tone::Positive,
                "Account verification available",
            ),
            (
                Probe::NotConfigured,
                Tone::Negative,
                "Set up in Windows sign-in options",
            ),
            (Probe::Disabled, Tone::Negative, "Disabled by policy"),
            (Probe::Busy, Tone::Caution, "Busy · check again"),
            (Probe::Absent, Tone::Negative, "Not detected"),
            (Probe::Unknown, Tone::Caution, "Could not check"),
        ] {
            report.local_verification = Some(LocalVerification::Windows { hello: probe });
            let rows = setup_summary(&report, &host(Platform::Windows), vec![]).sections;
            assert!(rows.contains(&status("Windows Hello", value, tone)));
            assert!(rows.contains(&status(
                "Local signing",
                "Blocked · private storage unavailable",
                Tone::Negative
            )));
            assert!(!rows.contains(&Section::Heading("\nSIGNING OPTIONS".into())));
            assert!(rows.contains(&status(
                "Hello signing",
                "Native signing unavailable",
                Tone::Negative
            )));
        }
        report.storage_refusal = None;
        report.local_verification = Some(LocalVerification::Linux {
            fingerprint: Probe::Available,
            tpm: Probe::Absent,
        });
        let rows = setup_summary(&report, &host(Platform::Linux), vec![]).sections;
        assert!(rows.contains(&status(
            "Fingerprint",
            "Reader detected by fprintd",
            Tone::Positive
        )));
        assert!(rows.contains(&status("TPM", "Not detected", Tone::Negative)));
        assert!(rows.contains(&status(
            "Fingerprint key",
            "Native signing unavailable",
            Tone::Negative
        )));
    }

    #[test]
    #[trace("FR-005-AC-1", "FR-007-AC-5", "FR-007-AC-16", "FR-015-AC-2")]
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
        let mut local = host(Platform::Mac);
        local.usb = Usb::YubiKeyFido;
        let screen = setup_summary(&report, &local, vec![]);
        assert!(screen.sections.contains(&status(
            "YubiKey",
            "USB connected · FIDO advertised",
            Tone::Positive
        )));
        assert!(screen
            .sections
            .contains(&status("Software key", "Supported", Tone::Positive)));
        for (name, reason) in [
            ("YubiKey signing", "Needs a FIDO provider"),
            ("macOS identity", "Needs post-quantum support"),
            ("Post-quantum", "Not supported"),
        ] {
            assert!(screen
                .sections
                .contains(&status(name, reason, Tone::Negative)));
        }
    }

    #[test]
    #[trace("FR-007-AC-16", "FR-005-AC-9")]
    fn provider_health_is_independent_of_version_and_usb_visibility() {
        let mut report = sample_report();
        report.openssh_version = "OpenSSH_for_Windows_9.5p1, LibreSSL".into();
        for (provider, tone) in [
            (ProviderFact::BuiltIn, Tone::Positive),
            (ProviderFact::ExternalOnly, Tone::Negative),
            (ProviderFact::HelperBroken, Tone::Negative),
            (ProviderFact::HelperNotFound, Tone::Caution),
            (ProviderFact::Unanswered, Tone::Caution),
        ] {
            for usb in [
                Usb::Absent,
                Usb::Unknown,
                Usb::Yubico,
                Usb::YubiKey,
                Usb::YubiKeyFido,
            ] {
                let rows = host_rows(
                    &report,
                    &Observations {
                        platform: Platform::Windows,
                        provider,
                        usb,
                    },
                );
                assert!(rows.contains(&status("OpenSSH", "9.5p1", Tone::Positive)));
                assert!(
                    matches!(&rows[3], Section::Status{ label, tone: actual, .. } if label == "FIDO provider" && *actual == tone)
                );
            }
        }
        assert_eq!(version("OpenSSH_10.6p2, OpenSSL"), Some("10.6p2"));
        assert_eq!(version("error"), None);
        assert_eq!(version("OpenSSH_10.6\nSuccess"), None);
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
