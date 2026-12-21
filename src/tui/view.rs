// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! One presentation model and IX palette for all terminal workflows.
use crossterm::event::KeyCode;
use ix_trace_rs::implements;
use ratatui::{
    layout::{Constraint, Layout, Margin, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap},
    Frame,
};

use super::host::{Usb, UsbStatus};

pub(super) mod form;

struct Action {
    label: &'static str,
    verb: &'static str,
}
/// Stable action indices. The visible order depends on local policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum MenuAction {
    Setup,
    Enroll,
    CreateRequest,
    Sign,
    Verify,
    Status,
    Export,
    Trust,
    Exit,
    Manage,
}
impl MenuAction {
    pub(super) const ALL: [Self; 10] = [
        Self::Setup,
        Self::Enroll,
        Self::CreateRequest,
        Self::Sign,
        Self::Verify,
        Self::Status,
        Self::Export,
        Self::Trust,
        Self::Exit,
        Self::Manage,
    ];
    pub(super) const fn index(self) -> usize {
        self as usize
    }
}
const ACTIONS: [Action; 10] = [
    Action {
        label: "Check OpenSSH",
        verb: "Check OpenSSH",
    },
    Action {
        label: "Set up signing",
        verb: "Set up signing",
    },
    Action {
        label: "Create request",
        verb: "Create request",
    },
    Action {
        label: "Sign request",
        verb: "Sign",
    },
    Action {
        label: "Verify response",
        verb: "Verify",
    },
    Action {
        label: "Saved sessions",
        verb: "Resume",
    },
    Action {
        label: "Export results",
        verb: "Export",
    },
    Action {
        label: "Trust a signer",
        verb: "Identity",
    },
    Action {
        label: "Exit",
        verb: "Exit",
    },
    Action {
        label: "Manage keys",
        verb: "Manage keys",
    },
];

/// Workflow context; presentation never derives it from arbitrary message text.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ScreenKind {
    /// Entry point and next steps.
    #[default]
    Overview,
    /// Read-only prerequisite information.
    Setup,
    /// Public text entry, never a secret prompt.
    Form,
    /// Selection of a signer, purpose or session.
    Choice,
    /// Noninteractive work is running.
    Progress,
    /// Explicit approval before an operation.
    Confirm,
    /// Completed local operation and its next action.
    Result,
    /// Typed operation refusal or failure.
    Error,
    /// Durable state and recovery information.
    Session,
    /// Independent verification facts or public export information.
    Evidence,
}
impl ScreenKind {
    #[implements("FR-007-AC-1", "FR-007-AC-5")]
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Overview => "OVERVIEW",
            Self::Setup => "CAPABILITIES",
            Self::Form => "PUBLIC INPUT",
            Self::Choice => "SELECT",
            Self::Progress => "WORKING",
            Self::Confirm => "REVIEW & CONFIRM",
            Self::Result => "RESULT",
            Self::Error => "ATTENTION",
            Self::Session => "SESSION",
            Self::Evidence => "EVIDENCE",
        }
    }
}
/// Explicit display emphasis, supplied by the workflow from typed facts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tone {
    /// Informational state; no success or trust assertion.
    Neutral,
    /// A specific named check succeeded.
    Positive,
    /// Unavailable, unknown or requiring an operator decision.
    Caution,
    /// A specific check failed or an operation returned an error.
    Negative,
}
/// Semantic content shared by workflow producers, the renderer and previews.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Section {
    /// A selected key in the setup preview.
    KeyPreview {
        /// Match the column layout used by the preview heading.
        wide: bool,
        /// Role shown in the first column.
        role: String,
        /// Key provider.
        source: String,
        /// Selected key type.
        algorithm: String,
        /// Protection tier.
        protection: String,
        /// Whether this route failed the support check.
        refused: bool,
    },
    /// Position in a signing ceremony. Never derived from statement text.
    SigningStep {
        /// One-based position.
        current: usize,
        /// Number of required signatures.
        total: usize,
    },
    /// Local subsection title.
    Heading(String),
    /// Ordinary explanatory text, with terminal escapes removed for display.
    Text(String),
    /// A named value; neither member determines a status tone.
    Field {
        /// Public label.
        label: String,
        /// Public value.
        value: String,
    },
    /// One explicit evidence fact, with a label and a redundant glyph.
    Status {
        /// Fact being reported.
        label: String,
        /// Fact's displayed value.
        value: String,
        /// Emphasis chosen by the fact's producer.
        tone: Tone,
    },
    /// Opaque signing text. It is never parsed into styled fields or rewritten.
    ExactText(String),
    /// Supporting explanation, visually subordinate to values.
    Note(String),
}
/// Active controls are pinned outside the scrollable detail region.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum Controls {
    /// Dashboard workflow navigation.
    #[default]
    Menu,
    /// One public, editable value; OpenSSH owns every secret prompt.
    Input {
        /// Current public input.
        value: String,
    },
    /// Keyboard selection; selected rows remain visible even in a narrow view.
    Choices {
        /// Public option labels.
        options: Vec<String>,
        /// Current option index.
        selected: usize,
    },
    /// No interactive action while noninteractive work runs.
    Wait,
}
/// Result of a public-field or choice key, consumed by the interactive loop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Interaction {
    /// Keep editing or navigating the current view.
    Pending,
    /// Submit the current public value or selected choice.
    Submit,
    /// Return to the dashboard before an operation starts.
    Back,
}
/// Complete display state; it contains no authoritative cryptographic decision.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Screen {
    /// Workflow context.
    pub kind: ScreenKind,
    /// Public panel title.
    pub title: String,
    /// Explicit semantic content, in reading order.
    pub sections: Vec<Section>,
    /// Active controls and contextual help.
    pub controls: Controls,
}
impl Screen {
    /// Build a noninteractive result or detail screen using dashboard controls.
    pub fn new(kind: ScreenKind, title: &str, sections: Vec<Section>) -> Self {
        Self {
            kind,
            title: title.into(),
            sections,
            controls: Controls::Menu,
        }
    }
    /// Build a public-field form, keeping its value separate from instructions.
    #[implements("FR-007-AC-4", "FR-007-AC-5", "FR-007-AC-6")]
    pub fn form(label: &str, value: &str) -> Self {
        Self {
            kind: ScreenKind::Form,
            title: label.into(),
            sections: Vec::new(),
            controls: Controls::Input {
                value: value.into(),
            },
        }
    }
    /// Build a choice or confirmation screen with separately scrollable details.
    #[implements("FR-007-AC-5", "FR-007-AC-6")]
    pub fn choice(kind: ScreenKind, title: &str, sections: Vec<Section>, options: &[&str]) -> Self {
        Self {
            kind,
            title: title.into(),
            sections,
            controls: Controls::Choices {
                options: options.iter().map(|s| (*s).into()).collect(),
                selected: 0,
            },
        }
    }
}
/// Pure UI state shared by the interactive loop and backend-independent previews.
#[derive(Default)]
pub struct Dashboard {
    /// Selected dashboard action index.
    pub selected: usize,
    /// Actions hidden because the selected local policy does not offer them.
    pub hidden: [bool; 10],
    /// This policy can share the local signing identity.
    pub can_share: bool,
    /// Alternate diagnostic or verification view toggled by F2.
    pub evidence: Option<Screen>,
    /// Typed current workflow view.
    pub screen: Screen,
    /// Whether explicit foreground/background colors are permitted.
    pub color: bool,
    /// Progress tick while noninteractive work runs.
    pub tick: usize,
    /// Vertical detail offset, controlled by Page Up/Down.
    pub scroll: u16,
}
impl Dashboard {
    /// Handle the same public input and selection keys used by terminal workflows.
    #[implements("FR-007-AC-1", "FR-007-AC-6", "FR-007-AC-7")]
    pub fn interact(&mut self, key: KeyCode) -> Interaction {
        if self.scroll_key(key) {
            return Interaction::Pending;
        }
        if key == KeyCode::Esc {
            return Interaction::Back;
        }
        match &mut self.screen.controls {
            Controls::Input { value } => match key {
                KeyCode::Enter if !value.is_empty() => return Interaction::Submit,
                KeyCode::Backspace => {
                    value.pop();
                }
                KeyCode::Char(c) if (' '..='~').contains(&c) && value.len() < 4096 => value.push(c),
                _ => {}
            },
            Controls::Choices { options, selected } if !options.is_empty() => match key {
                KeyCode::Down | KeyCode::Char('j') => *selected = (*selected + 1) % options.len(),
                KeyCode::Up | KeyCode::Char('k') => {
                    *selected = (*selected + options.len() - 1) % options.len()
                }
                KeyCode::Enter => return Interaction::Submit,
                _ => {}
            },
            Controls::Choices { .. } | Controls::Menu | Controls::Wait => {}
        }
        Interaction::Pending
    }
    /// Scroll one rendered row so even a one-row viewport cannot skip details.
    /// Returns whether the key matched.
    #[implements("FR-007-AC-6")]
    pub fn scroll_key(&mut self, key: KeyCode) -> bool {
        match key {
            KeyCode::PageDown => self.scroll = self.scroll.saturating_add(1),
            KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(1),
            _ => return false,
        }
        true
    }
    #[implements("FR-007-AC-1", "FR-007-AC-9")]
    pub(super) fn label(&self, index: usize) -> &'static str {
        if index == MenuAction::Trust.index() && self.can_share {
            "Share signer"
        } else {
            ACTIONS[index.min(ACTIONS.len() - 1)].label
        }
    }
    #[implements("FR-007-AC-1", "FR-007-AC-10")]
    fn menu(&self) -> impl Iterator<Item = MenuAction> + '_ {
        use MenuAction::*;
        [
            Enroll,
            CreateRequest,
            Sign,
            Verify,
            Status,
            Export,
            Trust,
            Setup,
            Manage,
            Exit,
        ]
        .into_iter()
        .filter(|action| !self.hidden[action.index()])
    }
    /// Apply dashboard navigation; returns the selected action on Enter.
    #[implements("FR-007-AC-1", "FR-007-AC-5", "FR-007-AC-6", "FR-007-AC-10")]
    pub fn key(&mut self, key: KeyCode) -> Option<usize> {
        if key == KeyCode::F(2) {
            if let Some(screen) = self.evidence.as_mut() {
                std::mem::swap(screen, &mut self.screen);
                self.scroll = 0;
            }
            return None;
        }
        if self.scroll_key(key) {
            return None;
        }
        match key {
            KeyCode::Down | KeyCode::Char('j') | KeyCode::Up | KeyCode::Char('k') => {
                let rows: Vec<_> = self.menu().map(MenuAction::index).collect();
                let current = rows.iter().position(|i| *i == self.selected)?;
                let delta = if matches!(key, KeyCode::Down | KeyCode::Char('j')) {
                    1
                } else {
                    rows.len() - 1
                };
                self.selected = rows[(current + delta) % rows.len()];
            }
            KeyCode::Char('m' | 'M') => return Some(MenuAction::Manage.index()),
            KeyCode::Enter => return Some(self.selected),
            KeyCode::Esc | KeyCode::Char('q') => return Some(MenuAction::Exit.index()),
            _ => {}
        }
        None
    }
}

// Orbital blues for navigation, mint for the current action.
pub(super) struct Palette {
    pub(super) color: bool,
}
impl Palette {
    #[implements("FR-007-AC-1", "FR-007-AC-5")]
    pub(super) fn base(&self) -> Style {
        self.pair(Color::Rgb(221, 231, 246), Color::Rgb(16, 22, 29))
    }
    #[implements("FR-007-AC-1", "FR-007-AC-5")]
    pub(super) fn panel(&self) -> Style {
        self.pair(Color::Rgb(221, 231, 246), Color::Rgb(23, 32, 40))
    }
    #[implements("FR-007-AC-1", "FR-007-AC-5")]
    fn pair(&self, fg: Color, bg: Color) -> Style {
        if self.color {
            Style::default().fg(fg).bg(bg)
        } else {
            Style::default()
        }
    }
    #[implements("FR-007-AC-1", "FR-007-AC-5")]
    fn ink(&self, fg: Color) -> Style {
        if self.color {
            Style::default().fg(fg)
        } else {
            Style::default()
        }
    }
    #[implements("FR-007-AC-1", "FR-007-AC-5")]
    pub(super) fn heading(&self) -> Style {
        self.ink(Color::Indexed(117)).add_modifier(Modifier::BOLD)
    }
    #[implements("FR-007-AC-1", "FR-007-AC-5")]
    pub(super) fn label(&self) -> Style {
        self.ink(Color::Rgb(163, 182, 200))
    }
    #[implements("FR-007-AC-1", "FR-007-AC-5")]
    pub(super) fn selected(&self) -> Style {
        if self.color {
            self.pair(Color::Rgb(121, 229, 192), Color::Rgb(25, 51, 47))
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
        }
    }
    #[implements("FR-007-AC-1", "FR-007-AC-5")]
    pub(super) fn keycap(&self) -> Style {
        if self.color {
            self.pair(Color::Rgb(10, 16, 28), Color::Rgb(121, 229, 192))
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
        }
    }
    #[implements("FR-007-AC-1", "FR-007-AC-5", "FR-007-AC-16")]
    pub(super) fn tone(&self, tone: Tone) -> (&'static str, Style) {
        let (glyph, color) = match tone {
            Tone::Neutral => ("·", Color::Indexed(67)),
            Tone::Positive => ("✓", Color::Indexed(78)),
            Tone::Caution => ("!", Color::Indexed(215)),
            Tone::Negative => ("×", Color::Indexed(167)),
        };
        (glyph, self.ink(color).add_modifier(Modifier::BOLD))
    }
    #[implements("FR-007-AC-1", "FR-007-AC-5")]
    pub(super) fn band(&self, tone: Tone) -> Style {
        match tone {
            Tone::Neutral => self.pair(Color::Rgb(189, 215, 239), Color::Rgb(24, 37, 51)),
            Tone::Positive => self.pair(Color::Rgb(121, 229, 192), Color::Rgb(25, 51, 47)),
            Tone::Caution => self.pair(Color::Rgb(255, 208, 138), Color::Rgb(50, 41, 30)),
            Tone::Negative => self.pair(Color::Rgb(255, 178, 172), Color::Rgb(57, 32, 36)),
        }
    }
    #[implements("FR-007-AC-5")]
    pub(super) fn block(&self, title: String) -> Block<'static> {
        Block::default()
            .title(Line::styled(title, self.heading()))
            .borders(Borders::ALL)
            .style(self.panel())
            .border_style(self.ink(Color::Indexed(60)))
    }
}
/// Escape untrusted paths/tool output before terminal placement.
#[implements("FR-007-AC-6")]
pub fn safe_text(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            if c == '\n' || (' '..='~').contains(&c) || matches!(c, '↑' | '↓' | '›' | '…' | '·')
            {
                c.to_string().chars().collect::<Vec<_>>()
            } else {
                c.escape_default().collect()
            }
        })
        .collect()
}
#[implements("FR-007-AC-5", "FR-007-AC-6")]
fn section_lines(
    sections: &[Section],
    palette: &Palette,
    width: u16,
    summary: bool,
) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let label_width = sections
        .iter()
        .filter_map(|s| match s {
            Section::Field { label, .. } | Section::Status { label, .. } => {
                Some(safe_text(label).chars().count())
            }
            _ => None,
        })
        .max()
        .unwrap_or(0)
        .min(usize::from(width / 2));
    for section in sections {
        match section {
            Section::SigningStep { .. } => continue,
            Section::Text(text) if text.is_empty() => {
                lines.push(Line::raw(""));
                continue;
            }
            Section::Heading(text) => lines.extend(
                safe_text(text)
                    .split('\n')
                    .map(|s| Line::styled(s.to_owned(), palette.heading())),
            ),
            Section::Text(text) | Section::ExactText(text) => {
                lines.extend(safe_text(text).split('\n').map(|s| Line::raw(s.to_owned())));
            }
            Section::Note(text) => lines.extend(
                safe_text(text)
                    .split('\n')
                    .map(|s| Line::styled(format!(" i  {s}"), palette.band(Tone::Neutral))),
            ),
            Section::Field { label, value } => {
                row_lines(&mut lines, label, value, " ", palette.label(), label_width);
            }
            Section::KeyPreview {
                role,
                source,
                algorithm,
                protection,
                refused,
                wide,
            } => {
                let key_style = if *refused {
                    palette.tone(Tone::Negative).1
                } else {
                    Style::default()
                };
                let role = Span::styled(format!("  {:<15}", safe_text(role)), palette.label());
                let source = safe_text(source);
                let algorithm = safe_text(algorithm);
                let check = if *refused {
                    Span::raw("")
                } else {
                    Span::styled(" ✓", palette.tone(Tone::Positive).1)
                };
                let protection = safe_text(protection);
                if *wide {
                    let padding =
                        " ".repeat(19usize.saturating_sub(algorithm.len() + check.width()));
                    lines.push(Line::from(vec![
                        role,
                        Span::raw(format!("{source:<16}")),
                        Span::styled(algorithm, key_style),
                        check,
                        Span::raw(padding),
                        Span::raw(protection),
                    ]));
                } else {
                    lines.push(Line::from(vec![role, Span::raw(source)]));
                    lines.push(Line::from(vec![
                        Span::raw("                 "),
                        Span::styled(algorithm, key_style),
                        check,
                    ]));
                    lines.push(Line::raw(format!("                 {protection}")));
                }
                continue;
            }
            Section::Status { label, value, tone } => {
                let (glyph, style) = palette.tone(*tone);
                if summary && matches!(tone, Tone::Positive | Tone::Negative) && label.is_empty() {
                    // Standalone status starts in the same column as the key names.
                    lines.push(Line::from(vec![
                        Span::raw("  "),
                        Span::styled(glyph, style),
                        Span::styled(format!(" {}", safe_text(value)), palette.label()),
                    ]));
                    continue;
                }
                let start = lines.len();
                row_lines(&mut lines, label, value, glyph, style, label_width);
                for line in &mut lines[start..] {
                    if summary && *tone == Tone::Positive {
                        line.style = palette.label();
                        line.spans[1].style = palette.label();
                    } else {
                        line.style = palette.band(*tone);
                    }
                }
            }
        }
        if !matches!(
            section,
            Section::Heading(_) | Section::Field { .. } | Section::Status { .. }
        ) {
            lines.push(Line::raw(""));
        }
    }
    lines
}
#[implements("FR-007-AC-5")]
fn row_lines(
    lines: &mut Vec<Line<'static>>,
    label: &str,
    value: &str,
    glyph: &str,
    style: Style,
    width: usize,
) {
    let label = safe_text(label);
    for (i, value) in safe_text(value).split('\n').enumerate() {
        let label = if i == 0 { label.as_str() } else { "" };
        let glyph = if i == 0 { glyph } else { " " };
        lines.push(Line::from(vec![
            Span::styled(glyph.to_owned(), style),
            Span::styled(format!(" {label:width$}  "), style),
            Span::raw(value.to_owned()),
        ]));
    }
}
#[implements("FR-007-AC-1", "FR-007-AC-5", "FR-007-AC-6", "FR-007-AC-9")]
fn help(frame: &mut Frame<'_>, area: Rect, app: &Dashboard, palette: &Palette) {
    let keys = match &app.screen.controls {
        Controls::Menu => vec![
            ("↑↓/jk", "Move"),
            ("M", "Keys"),
            ("Enter", ACTIONS[app.selected.min(ACTIONS.len() - 1)].verb),
            if app.evidence.is_some() {
                ("F2", "Toggle details")
            } else {
                ("PgUp/Dn", "Details")
            },
            ("Esc/q", "Exit"),
        ],
        Controls::Input { .. } => vec![
            ("Enter", "Continue"),
            ("⌫", "Edit"),
            ("PgUp/Dn", "Details"),
            ("Esc", "Back"),
        ],
        Controls::Choices { .. } => vec![
            ("↑↓/jk", "Select"),
            ("Enter", "Choose"),
            ("PgUp/Dn", "Details"),
            ("Esc", "Back"),
        ],
        Controls::Wait => vec![("…", "Working · please wait")],
    };
    draw_keys(frame, area, keys, palette);
}
#[implements("FR-007-AC-1", "FR-007-AC-5")]
fn draw_keys(frame: &mut Frame<'_>, area: Rect, keys: Vec<(&str, &str)>, palette: &Palette) {
    frame.render_widget(
        Paragraph::new(key_lines(area.width, keys, palette.keycap())).style(palette.panel()),
        area,
    );
}

#[implements("FR-007-AC-5", "FR-007-AC-26")]
fn key_lines(width: u16, keys: Vec<(&str, &str)>, key_style: Style) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let mut spans = Vec::new();
    let mut used = 0;
    for (key, label) in keys {
        let item_width = key.chars().count() + label.chars().count() + 4;
        if used + item_width > usize::from(width) && !spans.is_empty() {
            lines.push(Line::from(std::mem::take(&mut spans)));
            used = 0;
        }
        spans.push(Span::styled(format!(" {key} "), key_style));
        spans.push(Span::raw(format!(" {label} ")));
        used += item_width;
    }
    lines.push(Line::from(spans));
    lines
}

#[implements("FR-007-AC-5", "FR-007-AC-26")]
pub(super) fn footer_surface(
    frame: &mut Frame<'_>,
    area: Rect,
    palette: &Palette,
    keys: Vec<(&str, &str)>,
) -> Rect {
    let inner = area.inner(Margin::new(2, 0));
    let key_style = palette
        .ink(Color::Rgb(140, 201, 211))
        .add_modifier(Modifier::BOLD);
    let lines = key_lines(inner.width, keys, key_style);
    let height = u16::try_from(lines.len())
        .unwrap_or(u16::MAX)
        .min(area.height.saturating_sub(1));
    let shortcuts = Rect::new(inner.x, area.bottom() - height, inner.width, height);
    frame.render_widget(Paragraph::new(lines).style(palette.label()), shortcuts);
    let mut message = area;
    message.height = (area.height - height).min(4);
    message.y = shortcuts.y - message.height;
    let shade = palette.pair(Color::Rgb(185, 204, 223), Color::Rgb(10, 16, 23));
    frame.render_widget(Block::default().style(shade), message);
    message.inner(Margin::new(2, 0))
}

#[implements("FR-007-AC-29")]
pub(super) fn usb_badge(status: UsbStatus, palette: &Palette) -> Span<'static> {
    let (label, tone) = usb_label(status);
    Span::styled(format!(" {label} "), palette.band(tone))
}

#[implements("FR-007-AC-29")]
fn usb_label(status: UsbStatus) -> (&'static str, Tone) {
    match status {
        UsbStatus::Checking => ("Checking for YubiKey…", Tone::Neutral),
        #[cfg(any(target_os = "macos", target_os = "linux", test))]
        UsbStatus::Observed(Usb::YubiKey | Usb::YubiKeyFido) => {
            ("YubiKey connected", Tone::Positive)
        }
        UsbStatus::Observed(Usb::Absent) => ("YubiKey disconnected", Tone::Neutral),
        UsbStatus::Observed(Usb::Unknown) => ("YubiKey status unavailable", Tone::Neutral),
        UsbStatus::Observed(Usb::Yubico) => ("YubiKey status unclear", Tone::Caution),
    }
}
#[implements("FR-007-AC-5", "FR-007-AC-6")]
fn draw_controls(
    frame: &mut Frame<'_>,
    area: Rect,
    controls: &Controls,
    palette: &Palette,
    title: &str,
) {
    match controls {
        Controls::Input { value } => {
            // Keep the insertion end visible without changing the actual public input.
            let width = usize::from(area.width.saturating_sub(5));
            let value = safe_text(value);
            let tail: String = value
                .chars()
                .rev()
                .take(width)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            frame.render_widget(
                Paragraph::new(format!("› {tail}▏"))
                    .style(palette.selected())
                    .block(palette.block(format!(" {} ", safe_text(title)))),
                area,
            );
        }
        Controls::Choices { options, selected } => {
            draw_choices(frame, area, options, *selected, palette, Some(title));
        }
        Controls::Menu | Controls::Wait => {}
    }
}
#[implements("FR-007-AC-5", "FR-007-AC-6", "FR-007-AC-17")]
fn draw_choices(
    frame: &mut Frame<'_>,
    mut area: Rect,
    options: &[String],
    selected: usize,
    palette: &Palette,
    title: Option<&str>,
) {
    let width = usize::from(area.width.saturating_sub(4)).max(1);
    let items: Vec<_> = options
        .iter()
        .map(|s| {
            let chars: Vec<_> = safe_text(s).chars().collect();
            let lines: Vec<_> = chars
                .chunks(width)
                .map(|chunk| Line::raw(chunk.iter().collect::<String>()))
                .collect();
            ListItem::new(lines)
        })
        .collect();
    let mut state = ListState::default();
    state.select((!options.is_empty()).then_some(selected.min(options.len().saturating_sub(1))));
    let block = if let Some(title) = title {
        palette.block(format!(" {} ", safe_text(title)))
    } else {
        let height =
            u16::try_from(items.iter().map(ListItem::height).sum::<usize>()).unwrap_or(u16::MAX);
        let pad = u16::from(area.height.saturating_sub(height) >= 2);
        area.height = area.height.min(height.saturating_add(2 * pad));
        Block::default()
            .style(palette.panel())
            .padding(ratatui::widgets::Padding::vertical(pad))
    };
    frame.render_stateful_widget(
        List::new(items)
            .highlight_symbol("› ")
            .highlight_style(palette.selected())
            .block(block),
        area,
        &mut state,
    );
}
#[implements("FR-007-AC-5")]
fn wordmark(palette: &Palette) -> Line<'static> {
    Line::from(vec![
        Span::styled(" ⊖ ", palette.ink(Color::Indexed(117))),
        Span::styled(
            "S I G N E T",
            palette.ink(Color::Indexed(75)).add_modifier(Modifier::BOLD),
        ),
    ])
}

/// Render all workflow screens through one backend-independent palette and layout.
#[implements(
    "FR-007-AC-1",
    "FR-007-AC-2",
    "FR-007-AC-5",
    "FR-007-AC-6",
    "FR-007-AC-7",
    "FR-007-AC-8",
    "FR-007-AC-9"
)]
pub fn draw(frame: &mut Frame<'_>, app: &Dashboard) {
    let palette = Palette { color: app.color };
    let area = frame.area();
    frame.render_widget(Block::default().style(palette.base()), area);
    if area.width < 20 || area.height < 7 {
        let hint = match app.screen.controls {
            Controls::Menu => "Esc exits",
            Controls::Input { .. } | Controls::Choices { .. } => "Esc goes back",
            Controls::Wait => "Working",
        };
        frame.render_widget(
            Paragraph::new(format!("SIGNET\nEnlarge terminal\n{hint}")).style(palette.heading()),
            area,
        );
        return;
    }
    // "F2 Toggle details" takes one more column than "PgUp/Dn Details".
    let footer_width = if app.evidence.is_some() { 84 } else { 83 };
    let footer_height = if area.width < footer_width { 2 } else { 1 };
    let menu_visible = area.width >= 90 && matches!(app.screen.controls, Controls::Menu);
    let wordmark_only = app.screen.kind == ScreenKind::Overview && menu_visible;
    let regions = Layout::vertical([
        Constraint::Length(if wordmark_only { 1 } else { 2 }),
        Constraint::Min(1),
        Constraint::Length(footer_height),
    ])
    .split(area);
    // A list without supporting detail needs just one heading and a compact list.
    if let (ScreenKind::Choice, Controls::Choices { options, selected }, []) = (
        app.screen.kind,
        &app.screen.controls,
        app.screen.sections.as_slice(),
    ) {
        let title = safe_text(&app.screen.title);
        frame.render_widget(
            Paragraph::new(vec![
                wordmark(&palette),
                Line::styled(format!(" {title}"), palette.heading()),
            ]),
            regions[0],
        );
        let list = regions[1].inner(ratatui::layout::Margin::new(1, 0));
        draw_choices(frame, list, options, *selected, &palette, None);
        draw_keys(
            frame,
            regions[2],
            vec![("↑↓/jk", "Move"), ("Enter", "Choose"), ("Esc", "Back")],
            &palette,
        );
        return;
    }
    let suffix = if matches!(app.screen.controls, Controls::Wait) {
        [".", "..", "..."][(app.tick / 4) % 3]
    } else {
        ""
    };
    let action = app.label(app.selected);
    let context = if app.screen.kind == ScreenKind::Overview {
        if wordmark_only {
            Line::default()
        } else if matches!(app.screen.controls, Controls::Menu) {
            Line::styled(format!(" › {action}"), palette.heading())
        } else {
            Line::styled(format!("   {action}"), palette.label())
        }
    } else {
        let mut stage = Line::styled(
            format!(" {}{suffix}", app.screen.kind.label()),
            palette.heading(),
        );
        if stage.width() + 3 + action.len() <= usize::from(area.width) {
            stage.push_span(Span::styled(format!("   {action}"), palette.label()));
        }
        stage
    };
    frame.render_widget(
        Paragraph::new(vec![wordmark(&palette), context]),
        regions[0],
    );
    let progress = app
        .screen
        .sections
        .iter()
        .find_map(|section| match section {
            Section::SigningStep { current, total } => Some((*current, *total)),
            _ => None,
        });
    let detail = if let Some((current, total)) =
        progress.filter(|_| area.width >= 96 && area.height >= 20)
    {
        let [rail, body] =
            Layout::horizontal([Constraint::Length(23), Constraint::Min(1)]).areas(regions[1]);
        let mut steps = vec![
            Line::styled("  SIGN REQUEST", palette.heading()),
            Line::raw(""),
            Line::raw("  › Review"),
            Line::raw(""),
        ];
        let labels: &[&str] = if total == 2 {
            &["Companion key", "Primary key"]
        } else {
            &["Primary key"]
        };
        for (i, name) in labels.iter().enumerate() {
            let (symbol, style) = if i + 1 == current {
                ("◆", palette.selected())
            } else if i < current {
                ("✓", palette.band(Tone::Positive))
            } else {
                ("○", palette.label())
            };
            steps.push(Line::styled(format!("  {symbol} {name:<18}"), style));
            steps.push(Line::raw(""));
        }
        steps.push(Line::styled("  ○ Result", palette.label()));
        frame.render_widget(Paragraph::new(steps).style(palette.base()), rail);
        body
    } else if area.width >= 90 && matches!(app.screen.controls, Controls::Menu | Controls::Wait) {
        let columns =
            Layout::horizontal([Constraint::Length(28), Constraint::Min(1)]).split(regions[1]);
        let mut items = Vec::new();
        let mut selected = 0;
        for action in app.menu() {
            let group = match action {
                MenuAction::Enroll | MenuAction::CreateRequest if items.is_empty() => {
                    Some("SIGNING")
                }
                MenuAction::Status => Some("ACTIVITY"),
                MenuAction::Trust => Some("IDENTITY"),
                MenuAction::Setup if app.hidden[MenuAction::Trust.index()] => Some("IDENTITY"),
                _ => None,
            };
            if let Some(group) = group {
                if !items.is_empty() {
                    items.push(ListItem::new(""));
                }
                items.push(ListItem::new(group).style(palette.heading()));
            }
            if action.index() == app.selected {
                selected = items.len();
            }
            items.push(ListItem::new(app.label(action.index())));
        }
        let mut state = ListState::default().with_selected(Some(selected));
        frame.render_stateful_widget(
            List::new(items)
                .highlight_symbol("› ")
                .highlight_style(palette.selected())
                .block(palette.block(String::new())),
            columns[0],
            &mut state,
        );
        columns[1]
    } else {
        regions[1]
    };
    if app.screen.sections.is_empty() && matches!(app.screen.controls, Controls::Choices { .. }) {
        draw_controls(
            frame,
            detail,
            &app.screen.controls,
            &palette,
            &app.screen.title,
        );
        help(frame, regions[2], app, &palette);
        return;
    }
    let controls_height = match &app.screen.controls {
        Controls::Input { .. } => 3,
        Controls::Choices { options, .. } => u16::try_from(options.len())
            .unwrap_or(u16::MAX)
            .saturating_add(2)
            .min(detail.height.saturating_sub(3))
            .max(3),
        Controls::Menu | Controls::Wait => 0,
    }
    .min(detail.height);
    let paragraph = Paragraph::new(section_lines(
        &app.screen.sections,
        &palette,
        detail.width.saturating_sub(2),
        false,
    ))
    .wrap(Wrap { trim: false });
    let panels = if matches!(app.screen.controls, Controls::Input { .. }) {
        let natural_height = paragraph
            .line_count(detail.width.saturating_sub(2))
            .saturating_add(2);
        let body_height = u16::try_from(natural_height)
            .unwrap_or(u16::MAX)
            .min(detail.height.saturating_sub(controls_height));
        Layout::vertical([
            Constraint::Length(body_height),
            Constraint::Length(controls_height),
            Constraint::Min(0),
        ])
        .split(detail)
    } else {
        Layout::vertical([Constraint::Min(0), Constraint::Length(controls_height)]).split(detail)
    };
    let mut block = palette.block(format!(" {} ", safe_text(&app.screen.title)));
    if app.screen.kind == ScreenKind::Error {
        block = block.border_style(palette.tone(Tone::Negative).1);
    }
    let inner = block.inner(panels[0]);
    let count = paragraph.line_count(inner.width);
    frame.render_widget(block.clone(), panels[0]);
    let mut text_area = inner;
    if area.width >= 100
        && area.height >= 24
        && matches!(app.screen.kind, ScreenKind::Overview | ScreenKind::Progress)
    {
        let text_height = u16::try_from(count).unwrap_or(u16::MAX);
        let remaining = inner.height.saturating_sub(text_height);
        if remaining >= 20 && inner.width >= 38 {
            text_area.height = text_height;
            let art = Rect::new(inner.x, inner.y + text_height, inner.width, remaining);
            super::signet_art::draw(frame, art, app.tick, app.color);
        }
    }
    let max_scroll = count.saturating_sub(usize::from(inner.height));
    let scroll = usize::from(app.scroll).min(max_scroll);
    if max_scroll > 0 {
        block = block.title_bottom(Line::styled(
            format!(" {}/{} · PgUp/Dn ", scroll + 1, max_scroll + 1),
            palette.label(),
        ));
    }
    if max_scroll > 0 {
        frame.render_widget(block, panels[0]);
    }
    frame.render_widget(
        paragraph.scroll((u16::try_from(scroll).unwrap_or(u16::MAX), 0)),
        text_area,
    );
    draw_controls(
        frame,
        panels[1],
        &app.screen.controls,
        &palette,
        if matches!(app.screen.controls, Controls::Input { .. }) {
            "File path"
        } else {
            "Choose"
        },
    );
    help(frame, regions[2], app, &palette);
}

#[cfg(test)]
mod properties {
    use super::*;
    use ix_trace_rs::trace;

    #[test]
    #[trace("FR-007-AC-1", "FR-007-AC-9", "FR-007-AC-10")]
    fn every_nonempty_visibility_mask_forms_one_reversible_menu_cycle() {
        let order = [1, 2, 3, 4, 5, 6, 7, 0, 9, 8];
        for mask in 1u16..(1 << order.len()) {
            let hidden = std::array::from_fn(|i| mask & (1 << i) == 0);
            let visible: Vec<_> = order.into_iter().filter(|&i| !hidden[i]).collect();
            let mut app = Dashboard {
                hidden,
                selected: visible[0],
                ..Default::default()
            };
            for (down, up) in [
                (KeyCode::Down, KeyCode::Up),
                (KeyCode::Char('j'), KeyCode::Char('k')),
            ] {
                for &index in &visible {
                    assert_eq!(app.key(KeyCode::Enter), Some(index));
                    assert_eq!(app.key(down), None);
                    assert!(!app.hidden[app.selected]);
                }
                assert_eq!(app.selected, visible[0]);
                for &index in visible.iter().rev() {
                    assert_eq!(app.key(up), None);
                    assert_eq!(app.selected, index);
                }
            }
        }
    }

    #[test]
    #[trace("FR-007-AC-5", "FR-007-AC-6", "FR-017-AC-6")]
    fn evidence_round_trips_preserve_exact_text_menu_and_verdict() {
        let report = Screen::new(
            ScreenKind::Result,
            "Check only",
            vec![Section::Text("Not accepted".into())],
        );
        let details = Screen::new(
            ScreenKind::Evidence,
            "Details",
            vec![Section::ExactText("a  b\n\nq".into())],
        );
        let mut app = Dashboard {
            selected: 4,
            screen: report.clone(),
            evidence: Some(details.clone()),
            ..Default::default()
        };
        for expected in [&details, &report, &details, &report] {
            app.key(KeyCode::PageDown);
            assert_eq!(app.key(KeyCode::F(2)), None);
            assert_eq!(&app.screen, expected);
            assert_eq!((app.selected, app.scroll), (4, 0));
        }
    }
}
