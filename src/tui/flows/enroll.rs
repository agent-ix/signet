// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Choose a route and enroll its keys, or continue a saved enrollment.
use std::path::Path;

use ix_trace_rs::implements;

use super::super::host::{platform, Platform};
use super::super::owner::FlowResult;
use super::super::screens::{self, field};
use super::super::view::form::{choice, text, Draft, Field};
use super::super::view::{Screen, Section, Tone};
use super::View;
use crate::authenticator::AuthenticatorClass;
use crate::capability::KeyCapability;
use crate::enrollment::{EnrollmentPlan, EnrollmentRoute};
use crate::identity::NativeImport;
use crate::keys::{CompanionRule, KeyType, SignerMode, Tier};
use crate::openssh::OpenSsh;
use crate::session::{HomeOperation, OperatorAction, Session};
use crate::workflow::SetupReport;
use crate::workflow::{self, NextStep};

/// The enrollment routes of the dashboard, software first. A platform P-256
/// key is never preselected and always has a companion.
type Method = (&'static str, SignerMode, Option<AuthenticatorClass>);
const ROUTES: [Method; 6] = [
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
        "macOS · import existing identity",
        SignerMode::MacosNative,
        None,
    ),
    (
        "OpenSSH · Windows Hello declaration (UV)",
        SignerMode::YubikeyUv,
        Some(AuthenticatorClass::WindowsHelloTpm),
    ),
];

#[implements("FR-007-AC-16", "FR-018-AC-15")]
fn methods(host: Platform) -> Vec<Method> {
    ROUTES
        .into_iter()
        .filter(|(_, mode, class)| match (mode, class) {
            (SignerMode::MacosNative, _) => host == Platform::Mac,
            (_, Some(AuthenticatorClass::WindowsHelloTpm)) => host == Platform::Windows,
            _ => true,
        })
        .collect()
}

#[implements("FR-018-AC-2", "FR-018-AC-3")]
fn platform_methods(host: Platform, report: &SetupReport) -> Vec<Method> {
    let mut choices = methods(host);
    if let Some(route) = report.platform_signer.as_ref() {
        match (host, route.mode) {
            (Platform::Linux, SignerMode::LinuxFingerprint) => {
                choices.push(("Fingerprint · Linux TPM", route.mode, None))
            }
            (Platform::Windows, SignerMode::WindowsHello) => {
                choices.push(("Windows Hello · PIN, face or fingerprint", route.mode, None))
            }
            _ => {}
        }
    }
    choices
}
fn route(mode: SignerMode, class: Option<AuthenticatorClass>) -> EnrollmentRoute {
    let mut route = EnrollmentRoute {
        class,
        ..EnrollmentRoute::new(mode)
    };
    route.companion = route.companion_rule() == CompanionRule::Required;
    route
}
struct Setup {
    report: SetupReport,
    details: Screen,
    methods: Vec<Method>,
    method: usize,
    post_quantum: usize,
    primary: usize,
    name: String,
    native: [String; 4],
}

impl Setup {
    #[implements("FR-005-AC-17", "FR-015-AC-1", "FR-007-AC-5")]
    fn selected(&self) -> EnrollmentRoute {
        let (_, mode, class) = self.methods[self.method];
        let mut chosen = route(mode, class);
        let types = chosen.key_types();
        match chosen.companion_rule() {
            CompanionRule::Optional => {
                chosen.companion = self.post_quantum == 0;
                chosen.key_type = types.get(self.primary).copied();
            }
            CompanionRule::Forbidden if self.post_quantum == 0 => {
                chosen.key_type = Some(KeyType::COMPANION)
            }
            CompanionRule::Required | CompanionRule::Forbidden => {}
        }
        chosen
    }
    #[implements("FR-005-AC-6", "FR-005-AC-17", "FR-007-AC-10", "FR-018-AC-3")]
    fn routes(&self) -> Vec<(&'static str, Option<&workflow::RouteReport>)> {
        let selected = self.selected();
        let mut keys = Vec::new();
        if selected.companion {
            let route = self
                .report
                .key_types
                .iter()
                .find(|r| r.key_type == KeyType::COMPANION);
            keys.push(("Companion", route));
        }
        let key_type = selected.key_type.unwrap_or_else(|| selected.key_types()[0]);
        let primary = match selected.mode {
            SignerMode::LinuxFingerprint | SignerMode::WindowsHello => self
                .report
                .platform_signer
                .as_ref()
                .filter(|r| r.mode == selected.mode),
            SignerMode::MacosNative => Some(&self.report.macos_native),
            SignerMode::Software if key_type == KeyType::Ed25519 => Some(&self.report.software),
            _ => self
                .report
                .key_types
                .iter()
                .find(|r| r.key_type == key_type),
        };
        keys.push(("Primary", primary));
        keys
    }
}
impl Draft for Setup {
    #[implements("FR-007-AC-5", "FR-018-AC-2")]
    fn choice_changed(&mut self, field: usize) {
        if field == 0 {
            self.post_quantum = 0;
            self.primary = 0;
            self.native = Default::default();
        }
    }
    #[implements("FR-007-AC-5")]
    fn submit(&self) -> &'static str {
        "Next →"
    }
    #[implements("FR-007-AC-5")]
    fn submit_button(&self) -> bool {
        true
    }
    #[implements("FR-007-AC-5")]
    fn submit_hint(&self) -> &'static str {
        "Review your choices before registering."
    }
    #[implements("FR-007-AC-29")]
    fn uses_yubikey(&self) -> bool {
        self.selected().declared_class() == AuthenticatorClass::YubikeyFido2
    }
    #[implements(
        "FR-007-AC-5",
        "FR-005-AC-17",
        "FR-007-AC-4",
        "FR-018-AC-2",
        "FR-018-AC-15",
        "FR-018-AC-19"
    )]
    fn fields(&mut self) -> Vec<Field<'_>> {
        let selected = self.selected();
        let hint = match selected.mode {
            SignerMode::LinuxFingerprint => "Scan your enrolled finger for each TPM signature. The verifier sees an ECDSA signature, not a biometric result.",
            SignerMode::WindowsHello => "Use your PIN, face or fingerprint in Windows Hello. Signet never asks for your PIN.",
            SignerMode::Software => "A file passphrase protects the new key.",
            SignerMode::YubikeyTouch => "Each signature needs a YubiKey touch.",
            SignerMode::YubikeyUv if selected.declared_class() == AuthenticatorClass::WindowsHelloTpm => {
                "OpenSSH requires verification. Enter a Windows PIN only in Windows Hello, never in OpenSSH."
            }
            SignerMode::YubikeyUv => {
                "Confirm presence and verify yourself with a PIN or biometric."
            }
            SignerMode::YubikeyNoTouch => {
                "Signing can proceed without evidence of physical presence."
            }
            SignerMode::MacosNative => "Import an existing macOS identity.",
        };
        let mut rows = vec![choice(
            "Signing method",
            &mut self.method,
            self.methods.iter().map(|r| r.0),
            hint,
        )
        .group("SIGNING KEYS")];
        match selected.companion_rule() {
            CompanionRule::Forbidden => rows.push(choice(
                "Post-quantum",
                &mut self.post_quantum,
                ["On · hybrid key", "Off · Ed25519"],
                "Use one classical key or a single hybrid key combining ML-DSA-44 and Ed25519.",
            )),
            CompanionRule::Optional => {
                rows.push(choice(
                    "Primary key",
                    &mut self.primary,
                    selected.key_types().into_iter().map(KeyType::keygen_name),
                    "Choose a type both sides support.",
                ));
                rows.push(choice(
                    "Post-quantum",
                    &mut self.post_quantum,
                    ["On · software companion", "Off · YubiKey only"],
                    "Add a post-quantum software key.",
                ));
            }
            CompanionRule::Required => rows.push(Field::fixed(
                "Post-quantum",
                "Required · companion",
                "This platform identity requires a second signature from a software key.",
            )),
        }
        if selected.companion_rule() != CompanionRule::Forbidden {
            rows.push(Field::read_only_choice(
                "Secondary key",
                KeyType::COMPANION.keygen_name(),
                "Signet supports one companion key type.",
                selected.companion,
            ));
        }
        rows.push(
            text(
                "Signer name",
                &mut self.name,
                "Your public name on signed requests.",
            )
            .atom()
            .group("PUBLIC IDENTITY"),
        );
        if selected.mode == SignerMode::MacosNative {
            let [handle, public, reference, fingerprint] = &mut self.native;
            rows.extend([
                text(
                    "Handle path",
                    handle,
                    "Path to the existing local native key handle.",
                )
                .group("EXISTING IDENTITY"),
                text(
                    "Public key file",
                    public,
                    "Choose the matching public key file.",
                ),
                text(
                    "CTK reference",
                    reference,
                    "Enter the exact CryptoTokenKit identity reference.",
                ),
                text(
                    "Fingerprint",
                    fingerprint,
                    "Expected SHA256 fingerprint of this identity.",
                )
                .fingerprint(),
            ]);
        }
        rows
    }
    #[implements("FR-005-AC-6", "FR-005-AC-17", "FR-007-AC-5", "FR-018-AC-2")]
    fn summary(&self, width: u16) -> Vec<Section> {
        let selected = self.selected();
        let wide = width >= 76;
        let mut rows = vec![Section::Heading(if wide {
            format!(
                "  {:<15}{:<16}{:<19}{}",
                "KEY", "SOURCE", "KEY TYPE", "PROTECTION"
            )
        } else {
            "Keys to register".into()
        })];
        // Preview the primary first. Validation and registration retain provider order.
        for (label, route) in self.routes().into_iter().rev() {
            let kind = route.map_or_else(
                || {
                    if label == "Companion" {
                        KeyType::COMPANION
                    } else {
                        selected.key_type.unwrap_or_else(|| selected.key_types()[0])
                    }
                },
                |r| r.key_type,
            );
            let source = match kind {
                KeyType::Ed25519 | KeyType::Mldsa44Ed25519 | KeyType::Mldsa87P384 => "Software",
                _ => match selected.mode {
                    SignerMode::WindowsHello => "Windows Hello",
                    SignerMode::LinuxFingerprint => "Linux TPM",
                    SignerMode::MacosNative => "macOS identity",
                    _ if selected.declared_class() == AuthenticatorClass::WindowsHelloTpm => {
                        "Security key"
                    }
                    _ => "YubiKey",
                },
            };
            let protection = match route.map_or_else(|| kind.tier(), |r| r.tier) {
                Tier::PostQuantumDual => "Post-quantum hybrid",
                Tier::Classical256 => "Classical 256",
                Tier::Classical384 => "Classical 384",
                Tier::Rejected => "Unsupported",
            };
            let algorithm = kind.keygen_name();
            rows.push(Section::KeyPreview {
                wide,
                role: format!("{label} key"),
                source: source.into(),
                algorithm: algorithm.into(),
                protection: protection.into(),
                refused: route
                    .is_none_or(|r| r.reason.is_some() || r.capability != KeyCapability::Available),
            });
        }
        if let Some(message) = self.blocked() {
            rows.push(Section::Text(String::new()));
            rows.push(screens::status("", &message, Tone::Negative));
        }
        if selected.companion_rule() == CompanionRule::Required {
            rows.push(Section::Note(screens::COMPANION_NOTE.into()));
        }
        rows
    }
    #[implements("FR-007-AC-10", "FR-005-AC-6", "FR-018-AC-3", "FR-018-AC-19")]
    fn blocked(&self) -> Option<String> {
        if self.report.storage_refusal.is_some() {
            return Some(self.report.next_action.into());
        }
        self.routes().into_iter().find_map(|(role, route)| {
            let Some(route) = route else {
                return Some(format!("{role} key support unknown"));
            };
            let key = route.key_type.keygen_name();
            match route.capability {
                KeyCapability::Available if route.reason.is_none() => None,
                KeyCapability::Unsupported => Some(format!("OpenSSH does not support {key}")),
                KeyCapability::NoFidoProvider => Some(format!("No FIDO provider for {key}")),
                KeyCapability::Undetermined
                    if route.reason.as_ref().is_some_and(|r| {
                        r.layer == crate::error::ErrorLayer::Provider.as_str()
                    }) =>
                {
                    Some(if route.mode.platform_key() {
                        "Native signing service unavailable".into()
                    } else {
                        "Could not verify the FIDO provider".into()
                    })
                }
                KeyCapability::Undetermined => Some(format!("Could not check support for {key}")),
                KeyCapability::Available => Some(format!("{role} key unavailable ({key})")),
            }
        })
    }
    #[implements("FR-007-AC-5")]
    fn details(&self) -> Option<&Screen> {
        Some(&self.details)
    }
}

#[implements(
    "FR-007-AC-4",
    "FR-007-AC-5",
    "FR-007-AC-7",
    "FR-005-AC-17",
    "FR-007-AC-10",
    "FR-007-AC-16"
)]
pub(in crate::tui) fn run(view: &mut View<'_, '_>) -> FlowResult<Screen> {
    run_plan(view, integrated_route)
}

#[cfg(all(test, target_os = "linux"))]
pub(in crate::tui) fn run_native_fixture(view: &mut View<'_, '_>) -> FlowResult<Screen> {
    run_plan(view, |_, _| false)
}

#[implements("FR-007-AC-5")]
fn run_plan(
    view: &mut View<'_, '_>,
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "macos")),
        allow(unused_variables)
    )]
    use_integration: impl Fn(Platform, &EnrollmentRoute) -> bool,
) -> FlowResult<Screen> {
    view.require(HomeOperation::Enroll)?;
    let tool = view.selected.tool()?;
    let report = view.progress("Checking OpenSSH support…", || workflow::setup(&tool))?;
    let host = platform();
    let choices = platform_methods(host, &report);
    let mut draft = Setup {
        details: screens::setup_details(&report, host),
        methods: choices,
        report,
        method: 0,
        post_quantum: 0,
        primary: 0,
        name: String::new(),
        native: Default::default(),
    };
    loop {
        view.owner.edit(view.app, &mut draft, Some(&tool))?;
        let route = draft.selected();
        let plan = route.plan(&draft.name)?;
        let native = if route.mode == SignerMode::MacosNative {
            let [handle, public, reference, fingerprint] = &draft.native;
            NativeImport::from_fields(
                Some(Path::new(handle)),
                Some(Path::new(public)),
                Some(reference),
                Some(fingerprint),
            )?
        } else {
            None
        };
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if use_integration(host, &route) {
            return super::super::registration::start(view, &tool, &plan, native.as_ref());
        }
        if view.review(legacy_confirmation(&plan))? {
            let root = view.selected.sessions();
            let policy = &view.selected.policy;
            let mut session = view
                .progress("Checking the plan and creating its session…", || {
                    workflow::begin_enrollment(&root, &tool, &plan, policy, native.as_ref())
                })?;
            return complete(view, &tool, &mut session);
        }
    }
}

#[implements("FR-018-AC-2", "FR-018-AC-6", "FR-018-AC-15")]
fn integrated_route(host: Platform, route: &EnrollmentRoute) -> bool {
    matches!(host, Platform::Mac | Platform::Linux)
        && !matches!(
            route.mode,
            SignerMode::LinuxFingerprint | SignerMode::WindowsHello
        )
        && route.declared_class() != AuthenticatorClass::WindowsHelloTpm
}

fn legacy_confirmation(plan: &EnrollmentPlan) -> Screen {
    let mut sections = vec![field("Signer name", plan.principal())];
    sections.extend(plan.statement().into_iter().map(Section::Text));
    Screen::choice(
        super::ScreenKind::Confirm,
        "Review signer setup",
        sections,
        &["Continue to OpenSSH", "Edit setup"],
    )
}

/// Enroll every remaining key of a confirmed enrollment and publish it.
#[implements(
    "FR-007-AC-3",
    "FR-005-AC-16",
    "FR-012-AC-2",
    "FR-007-AC-15",
    "FR-018-AC-2"
)]
pub(super) fn complete(
    view: &mut View<'_, '_>,
    tool: &OpenSsh,
    session: &mut Session,
) -> FlowResult<Screen> {
    let policy = &view.selected.policy;
    while workflow::next_step(session) == NextStep::Enroll {
        let summary = workflow::summary(session);
        let (mode, declared_class, number, count) = workflow::prompt_step(session)?;
        let step = screens::KeyStep {
            mode,
            declared_class,
            number,
            count,
            enrolling: true,
        };
        let heading = screens::prompt_heading("Set up signing", &summary, mode);
        let attempt = view.owner.hand_off(|| {
            screens::prompt(&heading, None, view.app.color, &step)?;
            workflow::enroll_step(session, tool, policy, OperatorAction::Unknown)
        })?;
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
    let mut sections = vec![
        field("Signer name", enrolled.principal().to_owned()),
        field(
            "Signing method",
            enrolled
                .keys()
                .primary()
                .public
                .mode
                .as_str()
                .replace('_', " "),
        ),
        Section::Text(
            if enrolled.keys().companion().is_some() {
                "Both keys sign each request. The companion signs first."
            } else {
                "One key signs each request."
            }
            .into(),
        ),
    ];
    sections.extend(enrolled.keys().iter().map(|key| {
        field(
            &format!("{:?} fingerprint", key.public.role),
            key.public.fingerprint.clone(),
        )
    }));
    sections.push(Section::Note(
        "Compare these fingerprints with your verifier over a separate channel.".into(),
    ));
    Ok(screens::result(
        "Signer enrolled",
        sections,
        "Create a request or share your public enrollment.",
    ))
}

#[cfg(test)]
mod tests {
    use ix_trace_rs::trace;

    use super::*;

    #[test]
    #[trace("FR-018-AC-2", "FR-018-AC-6", "FR-018-AC-15")]
    fn routes_for_platform_enrollment_are_selected_before_registration_admission() {
        for (host, mode, class, integrated) in [
            (Platform::Linux, SignerMode::Software, None, true),
            (Platform::Linux, SignerMode::YubikeyTouch, None, true),
            (Platform::Mac, SignerMode::MacosNative, None, true),
            (Platform::Linux, SignerMode::LinuxFingerprint, None, false),
            (Platform::Windows, SignerMode::Software, None, false),
            (Platform::Windows, SignerMode::WindowsHello, None, false),
            (
                Platform::Windows,
                SignerMode::YubikeyUv,
                Some(AuthenticatorClass::WindowsHelloTpm),
                false,
            ),
        ] {
            assert_eq!(integrated_route(host, &route(mode, class)), integrated);
        }
    }

    #[test]
    #[trace("FR-007-AC-5", "FR-007-AC-6", "FR-007-AC-26", "FR-007-AC-29")]
    fn setup_rows_stay_fixed_while_the_bottom_panel_tracks_focus() {
        use crate::tui::host::{Usb, UsbStatus};
        use crate::tui::view::{form::Editor, Dashboard};
        use crossterm::event::KeyCode;
        use ratatui::{backend::TestBackend, style::Color, Terminal};

        for (width, height) in [(125, 32), (80, 24), (48, 12)] {
            let mut form = draft(Platform::Mac);
            form.method = 1;
            let mut app = Dashboard {
                color: true,
                ..Default::default()
            };
            let mut editor = Editor::default();
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            let mut initial = None;
            for hint in [
                "Each signature",
                "Choose a type",
                "Add a post-quantum",
                "Signet supports one",
                "Your public name",
                "Review your choices",
            ] {
                terminal
                    .draw(|f| {
                        editor.draw(
                            f,
                            &app,
                            &mut form,
                            Some(UsbStatus::Observed(Usb::YubiKeyFido)),
                        )
                    })
                    .unwrap();
                let buffer = terminal.backend().buffer();
                let rows: Vec<String> = buffer
                    .content()
                    .chunks(usize::from(width))
                    .map(|r| r.iter().map(|c| c.symbol()).collect())
                    .collect();
                let row = |needle: &str| {
                    rows.iter()
                        .position(|r| r.contains(needle))
                        .unwrap_or_else(|| panic!("Missing {needle} in {rows:#?}"))
                        as u16
                };
                let positions = [
                    "Signing method",
                    "Primary key",
                    "Post-quantum",
                    "Secondary key",
                    "Signer name",
                    "[ Next → ]",
                    if width >= 80 {
                        "SOURCE"
                    } else {
                        "Keys to register"
                    },
                ]
                .map(row);
                assert!(positions.is_sorted());
                let secondary = &rows[positions[3] as usize];
                assert!(secondary.contains("‹ mldsa44-ed25519 ›"));
                let x = secondary.chars().position(|c| c == '‹').unwrap();
                assert_eq!(
                    rows[positions[1] as usize].chars().position(|c| c == '‹'),
                    Some(x)
                );
                for arrow in ['‹', '›'] {
                    let x = secondary[..secondary.rfind(arrow).unwrap()].chars().count() as u16;
                    assert_eq!(buffer[(x, positions[3])].fg, Color::Rgb(163, 182, 200));
                }
                if hint == "Signet supports one" {
                    assert!(!rows.join("").contains("Change"));
                }
                assert_eq!(positions, *initial.get_or_insert(positions));
                assert_eq!(rows[0].trim(), "⊖ S I G N E T");
                assert!(!rows[1].contains("Set up signing"));
                assert_eq!(buffer[(3, 0)].fg, Color::Indexed(75));
                assert_eq!(buffer[(1, 0)].fg, Color::Indexed(117));
                for &y in &positions[..2] {
                    let line = &rows[usize::from(y)];
                    for arrow in ['‹', '›'] {
                        let x = line[..line.rfind(arrow).unwrap()].chars().count() as u16;
                        assert_eq!(buffer[(x, y)].fg, Color::Indexed(75));
                        assert_ne!(buffer[(x, y)].fg, buffer[(x - 1, y)].fg);
                        assert_eq!(buffer[(x, y)].bg, buffer[(3, y)].bg);
                    }
                }
                if hint == "Review your choices" {
                    assert_eq!(buffer[(3, positions[5])].bg, Color::Rgb(25, 51, 47));
                } else {
                    assert_eq!(buffer[(3, positions[5])].fg, Color::Indexed(78));
                    assert_eq!(buffer[(3, positions[5])].bg, Color::Rgb(23, 32, 40));
                }
                assert!(row(hint) > positions[6]);
                let usb_row = row("✓ YubiKey connected");
                assert_eq!(
                    usb_row,
                    if width >= 80 {
                        row("Companion key") + 2
                    } else {
                        positions[6]
                    }
                );
                assert!(!rows[1].contains("YubiKey"));
                let usb_x = rows[usize::from(usb_row)]
                    .split("YubiKey connected")
                    .next()
                    .unwrap()
                    .chars()
                    .count() as u16;
                assert_eq!(buffer[(usb_x, usb_row)].bg, buffer[(3, usb_row)].bg);
                assert_eq!(row("Esc  Home"), height - 1);
                assert!(!rows[row(hint) as usize].contains(['╭', '│', '╰']));
                assert_eq!(buffer[(25, row(hint))].bg, Color::Rgb(10, 16, 23));
                assert_eq!(buffer[(4, height - 1)].bg, Color::Rgb(16, 22, 29));
                assert!(buffer
                    .content()
                    .iter()
                    .all(|cell| cell.bg != Color::Rgb(121, 229, 192)));
                assert!(!rows.join("").contains("Both keys must sign"));
                if width >= 80 {
                    let compatibility = usb_row;
                    for key in ["ed25519-sk ✓", "mldsa44-ed25519 ✓"] {
                        let y = row(key);
                        let x = rows[usize::from(y)].chars().position(|c| c == '✓').unwrap();
                        assert_eq!(buffer[(x as u16, y)].fg, Color::Indexed(78));
                    }
                    let primary = rows
                        .iter()
                        .rposition(|line| line.contains("Primary key"))
                        .unwrap();
                    let companion = row("Companion key");
                    assert_eq!(usize::from(companion), primary + 1);
                    assert_eq!(compatibility, companion + 2);
                    assert!(rows[usize::from(compatibility - 1)].trim().is_empty());
                    let check = rows[usize::from(compatibility)]
                        .chars()
                        .position(|ch| ch == '✓')
                        .unwrap() as u16;
                    assert_eq!(
                        rows[usize::from(positions[6])].find("KEY"),
                        Some(usize::from(check))
                    );
                    assert_eq!(buffer[(check, compatibility)].fg, Color::Indexed(78));
                    assert_eq!(
                        buffer[(check + 2, compatibility)].fg,
                        Color::Rgb(163, 182, 200)
                    );
                    assert_eq!(
                        buffer[(check + 2, compatibility)].bg,
                        Color::Rgb(23, 32, 40)
                    );
                    assert_eq!(buffer[(1, positions[6])].bg, Color::Rgb(23, 32, 40));
                }
                editor.key(&mut form, &mut app, KeyCode::Down);
            }
            editor.key(&mut form, &mut app, KeyCode::Up);
            editor.key(&mut form, &mut app, KeyCode::Up);
            app.color = false;
            form.name.clear();
            editor.key(&mut form, &mut app, KeyCode::Enter);
            terminal
                .draw(|f| editor.draw(f, &app, &mut form, Some(UsbStatus::Observed(Usb::Absent))))
                .unwrap();
            let buffer = terminal.backend().buffer();
            assert!(buffer
                .content()
                .iter()
                .all(|cell| cell.fg == Color::Reset && cell.bg == Color::Reset));
            let plain: String = terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|cell| cell.symbol())
                .collect();
            assert!(plain.contains("× Check  Enter signer name."));
            assert!(plain.contains("‹ mldsa44-ed25519 ›"));
            assert!(plain.contains("× YubiKey disconnected"));
            form.method = 0;
            form.post_quantum = 1;
            terminal
                .draw(|f| editor.draw(f, &app, &mut form, Some(UsbStatus::Observed(Usb::Absent))))
                .unwrap();
            if width >= 80 {
                let rows: Vec<String> = terminal
                    .backend()
                    .buffer()
                    .content()
                    .chunks(usize::from(width))
                    .map(|row| row.iter().map(|cell| cell.symbol()).collect())
                    .collect();
                assert!(rows.iter().any(|line| line.contains("ed25519 ✓")));
                assert!(!rows.iter().any(|line| line.contains("OpenSSH compatible")));
            }
            assert!(!terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|cell| cell.symbol())
                .collect::<String>()
                .contains("YubiKey disconnected"));
        }
    }

    #[test]
    #[trace("FR-007-AC-5", "FR-005-AC-7", "FR-018-AC-3")]
    fn refused_setup_highlights_only_the_affected_algorithm_and_recovers() {
        use crate::tui::view::{form::Editor, Dashboard, Interaction};
        use crossterm::event::KeyCode;
        use ratatui::{
            backend::TestBackend,
            style::{Color, Modifier},
            Terminal,
        };
        for (width, height, color, companion) in
            [(100, 32, true, 1), (80, 24, false, 0), (48, 12, true, 1)]
        {
            let mut form = draft(Platform::Mac);
            form.method = 1;
            form.primary = 1;
            form.post_quantum = 1 - companion;
            let route = form
                .report
                .key_types
                .iter_mut()
                .find(|r| r.key_type == KeyType::Ecdsa384Sk)
                .unwrap();
            route.capability = KeyCapability::Unsupported;
            route.reason = Some(workflow::Refusal {
                code: "unavailable",
                layer: "tool",
                message: "/private/diagnostic".into(),
            });
            let mut editor = Editor::default();
            let mut app = Dashboard {
                color,
                ..Default::default()
            };
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            editor.key(&mut form, &mut app, KeyCode::BackTab);
            assert_eq!(
                editor.key(&mut form, &mut app, KeyCode::Enter),
                Interaction::Pending
            );
            terminal
                .draw(|f| editor.draw(f, &app, &mut form, None))
                .unwrap();
            let buffer = terminal.backend().buffer();
            let rows: Vec<String> = buffer
                .content()
                .chunks(usize::from(width))
                .map(|r| r.iter().map(|c| c.symbol()).collect())
                .collect();
            let screen = rows.join("\n");
            assert_eq!(
                screen
                    .matches("OpenSSH does not support ecdsa384-sk")
                    .count(),
                1,
                "{screen}"
            );
            for hidden in [
                "private/diagnostic",
                "OpenSSH compatible",
                "Choose a supported",
            ] {
                assert!(!screen.contains(hidden));
            }
            if width >= 80 {
                let header = rows.iter().position(|r| r.contains("SOURCE")).unwrap();
                let x = rows[header].find("KEY TYPE").unwrap() as u16;
                let key = &buffer[(x, header as u16 + 1)];
                assert!(key.modifier.contains(Modifier::BOLD));
                assert_eq!(
                    key.fg,
                    if color {
                        Color::Indexed(167)
                    } else {
                        Color::Reset
                    }
                );
                assert_eq!(key.bg, buffer[(x - 1, header as u16 + 1)].bg);
                if companion == 1 {
                    assert_ne!(key.fg, buffer[(x, header as u16 + 2)].fg);
                }
                let status = header + 3 + companion;
                assert!(rows[status - 1].trim().is_empty());
                assert_eq!(rows[status].find('×'), rows[header].find("KEY"));
            } else {
                for _ in 0..12 {
                    editor.key(&mut form, &mut app, KeyCode::PageDown);
                }
                terminal
                    .draw(|f| editor.draw(f, &app, &mut form, None))
                    .unwrap();
                let scrolled: String = terminal
                    .backend()
                    .buffer()
                    .content()
                    .iter()
                    .map(|c| c.symbol())
                    .collect();
                assert_eq!(
                    scrolled
                        .matches("× OpenSSH does not support ecdsa384-sk")
                        .count(),
                    1
                );
            }
            editor.key(&mut form, &mut app, KeyCode::Down);
            editor.key(&mut form, &mut app, KeyCode::Down);
            editor.key(&mut form, &mut app, KeyCode::Left);
            assert!(form.blocked().is_none());
            terminal
                .draw(|f| editor.draw(f, &app, &mut form, None))
                .unwrap();
            let after: String = terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect();
            assert!(!after.contains("does not support"));
            if width >= 80 {
                assert!(after.contains("ed25519-sk ✓"));
            }
        }
    }

    #[test]
    #[trace("FR-007-AC-6", "FR-007-AC-26")]
    fn one_row_setup_summary_scrolls_through_both_key_details() {
        use crate::tui::view::{form::Editor, Dashboard};
        use crossterm::event::KeyCode;
        use ratatui::{backend::TestBackend, Terminal};

        let mut form = draft(Platform::Mac);
        form.method = 1;
        let mut app = Dashboard::default();
        let mut editor = Editor::default();
        let mut terminal = Terminal::new(TestBackend::new(48, 12)).unwrap();
        let mut frames = Vec::new();
        for _ in 0..12 {
            terminal
                .draw(|f| editor.draw(f, &app, &mut form, None))
                .unwrap();
            let frame = terminal.backend().buffer();
            assert!(frame.content()[11 * 48..]
                .iter()
                .map(|cell| cell.symbol())
                .collect::<String>()
                .contains("Esc  Home"));
            frames.push(
                frame.content()[8 * 48..9 * 48]
                    .iter()
                    .map(|cell| cell.symbol())
                    .collect::<String>(),
            );
            editor.key(&mut form, &mut app, KeyCode::PageDown);
        }
        assert!(frames[0].contains("Keys to register") && frames[0].ends_with('↓'));
        for (index, detail) in [
            "Primary key",
            "ed25519-sk ✓",
            "Companion key",
            "mldsa44-ed25519 ✓",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                frames[index + 1..]
                    .iter()
                    .any(|row| row.contains(detail) && row.ends_with('↕')),
                "Missing {detail} in {frames:#?}"
            );
        }
        assert!(frames[11].contains("Post-quantum hybrid") && frames[11].ends_with('↑'));
        for _ in 0..12 {
            editor.key(&mut form, &mut app, KeyCode::PageUp);
        }
        terminal
            .draw(|f| editor.draw(f, &app, &mut form, None))
            .unwrap();
        let returned: String = terminal.backend().buffer().content()[8 * 48..9 * 48]
            .iter()
            .map(|cell| cell.symbol())
            .collect();
        assert_eq!(returned, frames[0]);
    }

    #[test]
    #[trace("FR-007-AC-5", "FR-005-AC-17")]
    fn post_quantum_starts_on_and_can_be_disabled_explicitly() {
        use crate::tui::view::{form::Editor, Dashboard};
        use crossterm::event::KeyCode::*;

        let mut form = draft(Platform::Mac);
        let mut editor = Editor::default();
        let mut app = Dashboard::default();
        assert_eq!(form.selected().key_type, Some(KeyType::COMPANION));
        assert!(!form.selected().companion);
        assert_eq!(form.fields().len(), 3);
        for key in [Down, Right] {
            editor.key(&mut form, &mut app, key);
        }
        assert_eq!(form.routes()[0].1.unwrap().key_type, KeyType::Ed25519);
        for key in [Up, Right, Down, Down] {
            editor.key(&mut form, &mut app, key);
        }
        assert!(form.selected().companion);
        assert_eq!(form.fields().len(), 5);
        editor.key(&mut form, &mut app, Left);
        assert!(!form.selected().companion);
        assert_eq!(form.fields().len(), 5);
        assert_eq!(form.routes().len(), 1);
        for key in [Right, Enter] {
            editor.key(&mut form, &mut app, key);
        }
        for key in [Right, Left] {
            editor.key(&mut form, &mut app, key);
            assert!(form.selected().companion);
            assert_eq!(form.routes()[0].1.unwrap().key_type, KeyType::COMPANION);
        }
    }

    #[test]
    #[trace("FR-007-AC-5")]
    fn disabled_secondary_keeps_its_row_and_skips_focus() {
        use crate::tui::view::{form::Editor, Dashboard};
        use crossterm::event::KeyCode::*;
        use ratatui::{
            backend::TestBackend,
            style::{Color, Modifier},
            Terminal,
        };
        for (width, height, color) in [(100, 32, true), (80, 24, false), (48, 12, true)] {
            let mut form = draft(Platform::Mac);
            form.method = 1;
            let mut app = Dashboard {
                color,
                ..Default::default()
            };
            let mut editor = Editor::default();
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            let mut initial = None;
            for (key, focus) in [
                (Down, "Primary key"),
                (Down, "Post-quantum"),
                (Left, "Post-quantum"),
                (Down, "Signer name"),
                (Up, "Post-quantum"),
                (Tab, "Signer name"),
                (BackTab, "Post-quantum"),
                (Enter, "Signer name"),
                (Up, "Post-quantum"),
                (Right, "Post-quantum"),
                (Down, "Secondary key"),
            ] {
                editor.key(&mut form, &mut app, key);
                terminal
                    .draw(|f| editor.draw(f, &app, &mut form, None))
                    .unwrap();
                let buffer = terminal.backend().buffer();
                let rows: Vec<String> = buffer
                    .content()
                    .chunks(usize::from(width))
                    .map(|row| row.iter().map(|cell| cell.symbol()).collect())
                    .collect();
                let row = |label: &str| rows.iter().position(|line| line.contains(label)).unwrap();
                let pos = [row("Secondary key"), row("Signer name"), row("[ Next → ]")];
                assert_eq!(pos, *initial.get_or_insert(pos));
                assert!(
                    rows.iter().any(|line| line.contains(&format!("› {focus}"))),
                    "{rows:?}"
                );
                let line = &rows[pos[0]];
                assert!(line.contains("‹ mldsa44-ed25519 ›"));
                if !form.selected().companion {
                    assert!(!rows.iter().any(|line| line.contains("Companion key")));
                    for (x, ch) in line.chars().enumerate().filter(|(_, c)| !c.is_whitespace()) {
                        let cell = &buffer[(x as u16, pos[0] as u16)];
                        if color {
                            assert_eq!(cell.fg, Color::Rgb(137, 149, 162), "{ch}");
                        } else {
                            assert_eq!(cell.fg, Color::Reset);
                            assert!(cell.modifier.contains(Modifier::DIM));
                        }
                    }
                }
            }
        }
    }

    fn draft(platform: Platform) -> Setup {
        let mut report = screens::tests::sample_report();
        for route in &mut report.key_types {
            route.capability = KeyCapability::Available;
            route.reason = None;
        }
        Setup {
            details: screens::setup_details(&report, platform),
            methods: methods(platform),
            report,
            method: 0,
            post_quantum: 0,
            primary: 0,
            name: "alice".into(),
            native: Default::default(),
        }
    }

    #[test]
    #[trace("FR-018-AC-2", "FR-018-AC-3", "FR-018-AC-15")]
    fn platform_setup_requires_the_right_host_and_a_companion_before_confirmation() {
        for (host, mode, kind, other) in [
            (
                Platform::Linux,
                SignerMode::LinuxFingerprint,
                KeyType::Ecdsa,
                Platform::Windows,
            ),
            (
                Platform::Windows,
                SignerMode::WindowsHello,
                KeyType::EcdsaSk,
                Platform::Linux,
            ),
        ] {
            let mut form = draft(host);
            form.report.platform_signer = Some(workflow::RouteReport {
                mode,
                key_type: kind,
                tier: kind.tier(),
                capability: KeyCapability::Available,
                reason: None,
            });
            form.methods = platform_methods(host, &form.report);
            assert!(!platform_methods(other, &form.report)
                .iter()
                .any(|m| m.1 == mode));
            form.method = form.methods.iter().position(|m| m.1 == mode).unwrap();
            assert_eq!(form.fields().len(), 4);
            assert_eq!(form.blocked(), None);
            let plan = form.selected().plan("alice").unwrap();
            assert_eq!(plan.keys().primary().key_type(), kind);
            let route = form.report.platform_signer.as_mut().unwrap();
            route.capability = KeyCapability::Undetermined;
            route.reason = Some(workflow::Refusal {
                code: "unavailable",
                layer: "provider",
                message: "native service detail".into(),
            });
            assert_eq!(
                form.blocked().as_deref(),
                Some("Native signing service unavailable")
            );
            let details = screens::setup_details(&form.report, host);
            assert!(details
                .sections
                .contains(&Section::Note("native service detail".into())));
            let route = form.report.platform_signer.as_mut().unwrap();
            route.capability = KeyCapability::Available;
            route.reason = None;
            assert_eq!(
                plan.keys().companion().unwrap().key_type(),
                KeyType::COMPANION
            );
            form.report
                .key_types
                .retain(|r| r.key_type != KeyType::COMPANION);
            assert!(form.blocked().is_some());
        }
    }

    #[test]
    #[trace("FR-007-AC-5", "FR-018-AC-2")]
    fn switching_method_preserves_only_the_public_name() {
        use crate::tui::view::{form::Editor, Dashboard};
        use crossterm::event::KeyCode;
        for host in [Platform::Mac, Platform::Windows, Platform::Linux] {
            let mut draft = draft(host);
            let mut editor = Editor::default();
            let mut app = Dashboard::default();
            for key in [KeyCode::Right, KeyCode::Left] {
                for _ in 0..draft.methods.len() {
                    draft.post_quantum = 1;
                    draft.primary = 1;
                    draft.native = std::array::from_fn(|_| "previous".to_owned());
                    let before = draft.method;
                    editor.key(&mut draft, &mut app, key);
                    assert_ne!(draft.method, before);
                    assert!(draft.native.iter().all(String::is_empty));
                    assert_eq!((draft.post_quantum, draft.primary), (0, 0));
                    assert_eq!(draft.name, "alice");
                }
            }
        }
    }

    #[test]
    #[trace("FR-005-AC-6", "FR-018-AC-2", "FR-018-AC-3")]
    fn missing_and_indeterminate_facts_never_offer_a_different_key() {
        use KeyCapability::*;
        for key in [KeyType::COMPANION, KeyType::EcdsaSk] {
            for capability in [
                None,
                Some(Available),
                Some(Unsupported),
                Some(NoFidoProvider),
                Some(Undetermined),
            ] {
                let mut draft = draft(Platform::Windows);
                draft.method = draft.methods.len() - 1;
                let routes = &mut draft.report.key_types;
                if let Some(status) = capability {
                    routes
                        .iter_mut()
                        .find(|r| r.key_type == key)
                        .unwrap()
                        .capability = status;
                } else {
                    routes.retain(|r| r.key_type != key);
                }
                assert_eq!(draft.blocked().is_none(), capability == Some(Available));
                assert_eq!(
                    draft.selected().declared_class(),
                    AuthenticatorClass::WindowsHelloTpm
                );
                assert!(draft.selected().companion);
                assert!(draft.details().is_some());
                draft.method = 0;
                assert_eq!(
                    draft.blocked().is_none(),
                    key != KeyType::COMPANION || capability == Some(Available)
                );
                draft.post_quantum = 1;
                assert!(draft.blocked().is_none());
            }
        }
    }

    #[test]
    #[trace("FR-018-AC-15")]
    fn windows_declaration_requires_verified_presence_and_a_companion() {
        let options = methods(Platform::Windows);
        let (label, mode, class) = options
            .into_iter()
            .find(|(_, _, c)| *c == Some(AuthenticatorClass::WindowsHelloTpm))
            .unwrap();
        assert!(label.contains("declaration"));
        let plan = route(mode, class).plan("signer").unwrap();
        let primary = plan.keys().primary();
        assert_eq!(primary.mode(), SignerMode::YubikeyUv);
        assert_eq!(primary.key_type(), KeyType::EcdsaSk);
        assert_eq!(
            plan.keys().companion().unwrap().key_type(),
            KeyType::COMPANION
        );
        let required = crate::keys::required_flags(primary.role(), primary.mode());
        assert!(required.user_verified && required.user_present);
    }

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
