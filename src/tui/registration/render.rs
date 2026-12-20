// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use ix_trace_rs::implements;
use ratatui::{
    layout::Rect,
    text::{Line, Span},
    widgets::{Paragraph, Wrap},
    Frame,
};

use super::super::host::{Usb, UsbStatus};
use super::super::view::{footer_surface, key_lines, safe_text, usb_badge, Palette, Tone};
use crate::authenticator::AuthenticatorClass;
use crate::enrollment::{EnrollmentPlan, PublicKey};
use crate::keys::{KeyChoice, KeyRole, SignerMode, Tier};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Action {
    Review,
    Resume,
    Prepare,
    FilePassphrase,
    ConfirmPassphrase,
    PinReady,
    Pin,
    Device,
    Checking,
    Publish,
    Publishing,
    Recovery,
    Cancelling,
    Stopping,
    ContinuePublication,
    Registered,
    Archived,
}
impl Action {
    fn title(self) -> &'static str {
        match self {
            Self::Review => "Review registration",
            Self::Resume => "Resume registration",
            Self::Prepare => "Preparing key…",
            Self::FilePassphrase => "File passphrase",
            Self::ConfirmPassphrase => "Confirm file passphrase",
            Self::PinReady | Self::Pin => "Security key PIN",
            Self::Device => "Waiting for your security key",
            Self::Checking => "Checking key…",
            Self::Publish => "Publish signer",
            Self::Publishing => "Checking publication…",
            Self::Recovery => "Registration needs attention",
            Self::Cancelling | Self::Stopping => "Stopping registration…",
            Self::ContinuePublication => "Inspect publication",
            Self::Registered => "Registered",
            Self::Archived => "Registration archived",
        }
    }

    fn guidance(self) -> &'static str {
        match self {
            Self::Review => "Review the keys and fresh policy path.",
            Self::Resume => "Continue with the first unstarted key.",
            Self::Prepare | Self::Checking => "Keep this terminal open.",
            Self::FilePassphrase => "Protect the local key file.",
            Self::ConfirmPassphrase => "Enter the same file passphrase.",
            Self::PinReady => "Press F2 to open a fresh PIN field.",
            Self::Pin => "Enter the PIN for this key.",
            Self::Device => "Touch your YubiKey if it flashes.",
            Self::Publish => "Save these exact identities to this policy.",
            Self::Publishing => "Checking both local policy files.",
            Self::Recovery => "Inspect saved evidence or archive.",
            Self::Cancelling | Self::Stopping => "Wait for the registration worker to stop.",
            Self::ContinuePublication => "Check both files or continue publication.",
            Self::Registered => "Compare fingerprints with your verifier.",
            Self::Archived => "Recorded key paths are retained.",
        }
    }

    fn controls(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Review | Self::Resume => &[("Enter", "Continue"), ("Esc", "Back")],
            Self::Publish => &[("Enter", "Publish"), ("Esc", "Back")],
            Self::ContinuePublication => &[
                ("Enter", "Save"),
                ("R", "Inspect"),
                ("A", "Archive"),
                ("Esc", "Back"),
            ],
            Self::Recovery => &[("R", "Inspect"), ("A", "Archive"), ("Esc", "Back")],
            Self::Registered | Self::Archived => &[("Enter", "Done"), ("Esc", "Back")],
            Self::PinReady => &[("F2", "Enter PIN"), ("Esc", "Cancel")],
            Self::FilePassphrase | Self::ConfirmPassphrase | Self::Pin => {
                &[("Enter", "Submit"), ("Esc", "Cancel")]
            }
            Self::Prepare | Self::Device | Self::Checking => &[("Esc", "Cancel")],
            Self::Stopping => &[("R", "Check again"), ("Esc", "Back")],
            Self::Publishing | Self::Cancelling => &[],
        }
    }
}

pub(super) struct Page<'a> {
    pub(super) plan: &'a EnrollmentPlan,
    pub(super) recorded: &'a [PublicKey],
    pub(super) destination: &'a str,
    pub(super) observation: Option<&'a str>,
    pub(super) usb: Option<UsbStatus>,
    pub(super) action: Action,
    pub(super) warning: Option<&'a str>,
    pub(super) mask: Option<usize>,
    pub(super) details: bool,
    pub(super) scroll: u16,
    pub(super) color: bool,
}

fn source(key: &KeyChoice) -> &'static str {
    match key.mode() {
        SignerMode::Software => "Software",
        SignerMode::MacosNative => "macOS",
        SignerMode::LinuxFingerprint => "Linux TPM",
        SignerMode::WindowsHello => "Windows Hello",
        SignerMode::YubikeyTouch | SignerMode::YubikeyUv | SignerMode::YubikeyNoTouch => "YubiKey",
    }
}

fn tier(key: &KeyChoice, wide: bool) -> &'static str {
    match (key.key_type().tier(), wide) {
        (Tier::PostQuantumDual, true) => "Post-quantum hybrid",
        (Tier::PostQuantumDual, false) => "Hybrid",
        (Tier::Classical256, true) => "Classical 256",
        (Tier::Classical384, true) => "Classical 384",
        (Tier::Classical256, false) => "C256",
        (Tier::Classical384, false) => "C384",
        (Tier::Rejected, _) => "Unsupported",
    }
}

const fn role(role: KeyRole) -> &'static str {
    match role {
        KeyRole::Companion => "Companion",
        KeyRole::Primary => "Primary",
    }
}

fn public_details(page: &Page<'_>) -> Vec<Line<'static>> {
    let mut lines: Vec<_> = page.plan.statement().into_iter().map(Line::from).collect();
    lines.push(Line::from(format!(
        "Policy  {}",
        safe_text(page.destination)
    )));
    for key in page.recorded {
        lines.push(Line::from(format!(
            "{}  {}",
            role(key.role),
            key.fingerprint
        )));
        lines.push(Line::from(safe_text(&key.allowed_signers_line)));
    }
    lines
}

fn visible_evidence(page: &Page<'_>) -> Vec<Line<'static>> {
    let mut lines: Vec<_> = page
        .observation
        .iter()
        .flat_map(|text| text.lines())
        .map(|line| Line::from(line.to_owned()))
        .collect();
    lines.push(Line::from(format!(
        "Policy  {}",
        safe_text(page.destination)
    )));
    for key in page.recorded {
        lines.push(Line::from(format!(
            "{}  {}",
            role(key.role),
            key.fingerprint
        )));
    }
    lines
}

#[implements("FR-007-AC-29")]
pub(super) fn shows_yubikey(plan: &EnrollmentPlan, recorded: &[PublicKey], action: Action) -> bool {
    plan.keys().primary().declared_class() == AuthenticatorClass::YubikeyFido2
        && !recorded.iter().any(|key| key.role == KeyRole::Primary)
        && matches!(
            action,
            Action::Review
                | Action::Resume
                | Action::Prepare
                | Action::FilePassphrase
                | Action::ConfirmPassphrase
                | Action::PinReady
                | Action::Pin
                | Action::Device
                | Action::Checking
        )
}

#[implements("FR-007-AC-26", "FR-007-AC-27", "FR-007-AC-28", "FR-007-AC-29")]
pub(super) fn draw(frame: &mut Frame<'_>, page: &Page<'_>) {
    let area = frame.area();
    let palette = Palette { color: page.color };
    frame.render_widget(Paragraph::new("").style(palette.base()), area);
    if area.height < 10 || area.width < 35 {
        frame.render_widget(Paragraph::new("Enlarge terminal · Esc Back"), area);
        return;
    }
    let line = |row| Rect::new(area.x + 2, area.y + row, area.width - 4, 1);
    let wide = area.width >= 82;
    let compact = area.height <= 14;
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("Register signer", palette.heading()),
            Span::raw(format!("  {}", safe_text(page.plan.principal()))),
        ])),
        line(0),
    );
    if let Some(usb) = page
        .usb
        .filter(|_| shows_yubikey(page.plan, page.recorded, page.action))
    {
        frame.render_widget(
            Paragraph::new(Line::from(usb_badge(usb, &palette))),
            line(1),
        );
    }

    for (index, key) in (0_u16..).zip(page.plan.keys().iter()) {
        let recorded = page.recorded.iter().any(|saved| saved.role == key.role());
        let focused = usize::from(index) == page.recorded.len()
            && !matches!(page.action, Action::Review | Action::Archived);
        let (mark, state, style) = if recorded {
            ("✓", "Recorded", palette.tone(Tone::Positive).1)
        } else if focused {
            (
                "›",
                match page.action {
                    Action::Resume => "Ready",
                    Action::Recovery | Action::Stopping => "Uncertain",
                    _ => "In progress",
                },
                palette.selected(),
            )
        } else {
            ("·", "Pending", palette.label())
        };
        let (role, algorithm) = (role(key.role()), key.key_type().keygen_name());
        let source = source(key);
        let tier = tier(key, wide);
        let row = if wide {
            format!("{mark}  {role:<12}{source:<14}{algorithm:<19}{tier:<22}{state}")
        } else {
            format!("{mark} {role:<9} {source} {algorithm} {tier}")
        };
        frame.render_widget(Paragraph::new(row).style(style), line(2 + index));
    }

    let action_row = if compact { 4 } else { 5 };
    frame.render_widget(
        Paragraph::new(page.action.title()).style(palette.heading()),
        line(action_row),
    );
    let footer_height = if compact { 5.min(area.height - 6) } else { 6 };
    let help_row = area.height - footer_height;
    if let Some(length) = page.mask {
        let full = (area.width - 6).min(42);
        let count = (usize::from(full) - 1).min(length);
        let mask = format!(
            " {}{}",
            "•".repeat(count),
            " ".repeat(usize::from(full) - count)
        );
        frame.render_widget(
            Paragraph::new(mask).style(palette.selected()),
            line(action_row + 1),
        );
        frame.set_cursor_position((
            area.x + 3 + u16::try_from(count).unwrap_or(0),
            area.y + action_row + 1,
        ));
    } else if !matches!(
        page.action,
        Action::PinReady | Action::Device | Action::Prepare | Action::Checking
    ) {
        let details = if page.details {
            public_details(page)
        } else {
            visible_evidence(page)
        };
        let evidence = Rect::new(
            area.x + 2,
            area.y + action_row + 1,
            area.width - 4,
            help_row.saturating_sub(action_row + 1),
        );
        frame.render_widget(
            Paragraph::new(details)
                .wrap(Wrap { trim: true })
                .scroll((page.scroll, 0)),
            evidence,
        );
    }

    let shelf = footer_surface(
        frame,
        Rect::new(area.x + 1, area.y + help_row, area.width - 2, footer_height),
        &palette,
    );
    let actions = page.action.controls();
    let mut keys = actions.to_vec();
    if page.mask.is_none()
        && actions.len() < 3
        && !matches!(
            page.action,
            Action::Device
                | Action::PinReady
                | Action::Prepare
                | Action::Checking
                | Action::Cancelling
                | Action::Stopping
        )
    {
        keys.push(("F3", "Details"));
    }
    let key_rows = if keys.is_empty() {
        Vec::new()
    } else {
        key_lines(shelf.width, keys, &palette)
    };
    let key_height = u16::try_from(key_rows.len()).unwrap_or(0);
    let key_top = shelf.bottom() - 1 - key_height;
    frame.render_widget(
        Paragraph::new(key_rows),
        Rect::new(shelf.x, key_top, shelf.width, key_height),
    );
    let guidance = match (page.action, page.usb) {
        (Action::Review | Action::Resume, Some(UsbStatus::Observed(Usb::Absent))) => {
            "Connect your YubiKey before continuing."
        }
        (Action::Device, Some(UsbStatus::Observed(Usb::Absent))) => {
            "Reconnect your YubiKey.\nTouch your YubiKey if it flashes."
        }
        _ => page.action.guidance(),
    };
    let help = match page.warning {
        Some(warning) => Paragraph::new(Line::styled(
            format!("! {warning}"),
            palette.tone(Tone::Caution).1,
        )),
        None => Paragraph::new(guidance),
    }
    .wrap(Wrap { trim: true });
    let available = key_top - shelf.y;
    let rows = u16::try_from(help.line_count(shelf.width))
        .unwrap_or(u16::MAX)
        .min(available);
    let gap = u16::from(key_height > 0 && available > rows);
    frame.render_widget(
        help,
        Rect::new(shelf.x, key_top - gap - rows, shelf.width, rows),
    );
}
