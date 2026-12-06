// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Keyboard-driven local workflow; OpenSSH exclusively owns secret prompts.
use std::io::{self, Stdout};
use std::path::Path;
use std::sync::{atomic::AtomicBool, mpsc, Arc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{self, EnterAlternateScreen, LeaveAlternateScreen},
};
use ix_trace_rs::implements;
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap},
    Frame, Terminal,
};
use uuid::Uuid;

use crate::identity::{IdentityPolicy, LocalPolicy};
use crate::openssh::{OpenSsh, PromptMode, SignerMode};
use crate::session::{self, OperatorAction, ReplayStore, Session};
use crate::statement::{Profile, Purpose, Statement};
use crate::{workflow, Error, ErrorCode, Result};

const ACTIONS: [&str; 8] = [
    "Setup & capabilities",
    "Enroll a signer",
    "Create a request",
    "Sign a request",
    "Verify a response",
    "Status & resume",
    "Export evidence",
    "Exit",
];
const SPINNER: [&str; 4] = ["◐", "◓", "◑", "◒"];
/// Pure dashboard selection shared by the interactive loop and renderer tests.
#[derive(Default)]
pub struct Dashboard {
    /// Selected action index.
    pub selected: usize,
    /// Safe workflow detail shown in the main panel.
    pub detail: String,
    /// Whether semantic color is permitted.
    pub color: bool,
    /// Progress tick while noninteractive work runs.
    pub tick: usize,
    /// Whether a noninteractive task is running.
    pub busy: bool,
    /// Vertical detail offset, controlled by Page Up/Down.
    pub scroll: u16,
}
impl Dashboard {
    /// Apply menu navigation; returns the selected action on Enter.
    #[implements("FR-007-AC-1")]
    pub fn key(&mut self, key: KeyCode) -> Option<usize> {
        match key {
            KeyCode::Down | KeyCode::Char('j') => {
                self.selected = (self.selected + 1) % ACTIONS.len()
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.selected = (self.selected + ACTIONS.len() - 1) % ACTIONS.len()
            }
            KeyCode::PageDown => self.scroll = self.scroll.saturating_add(8),
            KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(8),
            KeyCode::Enter => return Some(self.selected),
            KeyCode::Esc | KeyCode::Char('q') => return Some(7),
            _ => {}
        }
        None
    }
}
fn accent(color: bool) -> Style {
    if color {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default()
    }
}
/// Escape untrusted paths/tool output before terminal placement.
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
/// Render the main dashboard without choosing a terminal backend.
#[implements("FR-007-AC-1", "FR-007-AC-2")]
pub fn draw(frame: &mut Frame<'_>, app: &Dashboard) {
    let outer = Layout::vertical([
        Constraint::Length(4),
        Constraint::Min(10),
        Constraint::Length(3),
    ])
    .margin(1)
    .split(frame.area());
    let header = Paragraph::new(vec![
        Line::from(vec![
            Span::styled(
                " S I G N E T ",
                accent(app.color).add_modifier(Modifier::BOLD),
            ),
            Span::raw("  Human presence · exact meaning"),
        ]),
        Line::from("  Local signing, clear evidence, resumable work"),
    ]);
    frame.render_widget(header, outer[0]);
    let columns = Layout::horizontal([Constraint::Percentage(34), Constraint::Percentage(66)])
        .split(outer[1]);
    let items: Vec<ListItem<'_>> = ACTIONS
        .iter()
        .enumerate()
        .map(|(i, name)| ListItem::new(format!("  {:02}  {name}", i + 1)))
        .collect();
    let list = List::new(items)
        .block(
            Block::default()
                .title(" WORKFLOW ")
                .borders(Borders::ALL)
                .border_style(accent(app.color)),
        )
        .highlight_symbol("› ")
        .highlight_style(accent(app.color).add_modifier(Modifier::BOLD));
    let mut state = ListState::default();
    state.select(Some(app.selected));
    frame.render_stateful_widget(list, columns[0], &mut state);
    let title = if app.busy {
        format!(" {} WORKING ", SPINNER[app.tick % SPINNER.len()])
    } else {
        " NEXT ACTION ".into()
    };
    frame.render_widget(
        Paragraph::new(safe_text(&app.detail))
            .scroll((app.scroll, 0))
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .title(title)
                    .borders(Borders::ALL)
                    .border_style(accent(app.color)),
            ),
        columns[1],
    );
    frame.render_widget(Paragraph::new(" ↑↓ / j k  Navigate     Enter Continue   PgUp/PgDn Details   Esc/q Exit\n Secrets stay in OpenSSH. A valid signature does not prove trusted display.").style(accent(app.color)), outer[2]);
}
/// RAII terminal owner. No event-reader thread exists during child secret entry.
pub struct TerminalOwner {
    terminal: Terminal<CrosstermBackend<Stdout>>,
    active: bool,
    signal: signal_hook::SigId,
}
impl TerminalOwner {
    /// Enter alternate-screen/raw mode, retaining a restoration guard.
    pub fn enter() -> Result<Self> {
        let signal = signal_hook::flag::register(
            signal_hook::consts::SIGINT,
            Arc::new(AtomicBool::new(false)),
        )
        .map_err(|_| {
            Error::new(
                ErrorCode::Terminal,
                "cannot install terminal cancellation guard",
            )
        })?;
        if let Err(error) = terminal::enable_raw_mode() {
            signal_hook::low_level::unregister(signal);
            return Err(terminal_error(error));
        }
        if let Err(error) = execute!(io::stdout(), EnterAlternateScreen, cursor::Hide) {
            let _ = terminal::disable_raw_mode();
            signal_hook::low_level::unregister(signal);
            return Err(terminal_error(error));
        }
        match Terminal::new(CrosstermBackend::new(io::stdout())) {
            Ok(terminal) => Ok(Self {
                terminal,
                active: true,
                signal,
            }),
            Err(error) => {
                let _ = terminal::disable_raw_mode();
                let _ = execute!(io::stdout(), LeaveAlternateScreen, cursor::Show);
                signal_hook::low_level::unregister(signal);
                Err(terminal_error(error))
            }
        }
    }
    /// Suspend raw/alternate-screen ownership and restore after any child result.
    #[implements("FR-007-AC-3", "FR-007-AC-4", "NFR-001-AC-2")]
    pub fn with_child<T>(&mut self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        self.suspend()?;
        let result = operation();
        self.restore()?;
        result
    }
    fn suspend(&mut self) -> Result<()> {
        terminal::disable_raw_mode().map_err(terminal_error)?;
        execute!(
            self.terminal.backend_mut(),
            LeaveAlternateScreen,
            cursor::Show
        )
        .map_err(terminal_error)?;
        self.active = false;
        Ok(())
    }
    fn restore(&mut self) -> Result<()> {
        terminal::enable_raw_mode().map_err(terminal_error)?;
        self.active = true;
        execute!(
            self.terminal.backend_mut(),
            EnterAlternateScreen,
            cursor::Hide
        )
        .map_err(terminal_error)?;
        execute!(
            self.terminal.backend_mut(),
            terminal::Clear(terminal::ClearType::All),
            cursor::MoveTo(0, 0)
        )
        .map_err(terminal_error)?;
        self.terminal =
            Terminal::new(CrosstermBackend::new(io::stdout())).map_err(terminal_error)?;
        Ok(())
    }
    fn render(&mut self, app: &Dashboard) -> Result<()> {
        self.terminal
            .draw(|frame| draw(frame, app))
            .map_err(terminal_error)?;
        Ok(())
    }
    fn progress<T: Send>(
        &mut self,
        app: &mut Dashboard,
        label: &str,
        operation: impl FnOnce() -> Result<T> + Send,
    ) -> Result<T> {
        app.busy = true;
        app.detail = label.into();
        let result = std::thread::scope(|scope| {
            let (tx, rx) = mpsc::sync_channel(1);
            scope.spawn(move || {
                let _ = tx.send(operation());
            });
            loop {
                self.render(app)?;
                match rx.recv_timeout(Duration::from_millis(100)) {
                    Ok(result) => break result,
                    Err(mpsc::RecvTimeoutError::Timeout) => app.tick = app.tick.wrapping_add(1),
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        break Err(Error::new(
                            ErrorCode::Storage,
                            "worker ended without a result",
                        ))
                    }
                }
            }
        });
        app.busy = false;
        result
    }
    fn ask(&mut self, app: &mut Dashboard, label: &str, default: &str) -> Result<String> {
        app.scroll = 0;
        let mut value = default.to_owned();
        loop {
            app.detail = format!("{label}\n\n> {value}\n\nEnter  Continue     Esc  Cancel\nPublic fields only. Never enter a PIN or passphrase here.");
            self.render(app)?;
            if let Event::Key(key) = event::read().map_err(terminal_error)? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                match key.code {
                    KeyCode::Esc => {
                        return Err(Error::new(
                            ErrorCode::Cancelled,
                            "workflow cancelled before its next operation",
                        ))
                    }
                    KeyCode::Enter if !value.is_empty() => return Ok(value),
                    KeyCode::Backspace => {
                        value.pop();
                    }
                    KeyCode::Char(c) if (' '..='~').contains(&c) && value.len() < 4096 => {
                        value.push(c)
                    }
                    _ => {}
                }
            }
        }
    }
    fn choose(&mut self, app: &mut Dashboard, title: &str, options: &[&str]) -> Result<usize> {
        let mut selected = 0;
        app.scroll = 0;
        loop {
            app.detail = format!(
                "{title}\n\n{}\n\n↑↓ Select   PgUp/PgDn Details   Enter Continue   Esc Cancel",
                options
                    .iter()
                    .enumerate()
                    .map(|(i, v)| format!("{} {}", if selected == i { "›" } else { " " }, v))
                    .collect::<Vec<_>>()
                    .join("\n")
            );
            self.render(app)?;
            if let Event::Key(key) = event::read().map_err(terminal_error)? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                match key.code {
                    KeyCode::Down | KeyCode::Char('j') => selected = (selected + 1) % options.len(),
                    KeyCode::Up | KeyCode::Char('k') => {
                        selected = (selected + options.len() - 1) % options.len()
                    }
                    KeyCode::PageDown => app.scroll = app.scroll.saturating_add(8),
                    KeyCode::PageUp => app.scroll = app.scroll.saturating_sub(8),
                    KeyCode::Enter => {
                        app.scroll = 0;
                        return Ok(selected);
                    }
                    KeyCode::Esc => {
                        return Err(Error::new(ErrorCode::Cancelled, "selection cancelled"))
                    }
                    _ => {}
                }
            }
        }
    }
    fn select_session(&mut self, app: &mut Dashboard, root: &Path) -> Result<Uuid> {
        let mut ids = Vec::new();
        if root.exists() {
            for entry in std::fs::read_dir(root)? {
                let entry = entry?;
                if let Some(id) = entry
                    .file_name()
                    .to_str()
                    .and_then(|v| Uuid::parse_str(v).ok())
                {
                    ids.push(id);
                }
            }
        }
        ids.sort();
        if ids.is_empty() {
            return Err(Error::new(
                ErrorCode::Interrupted,
                "No sessions yet. Enroll a signer, then create a request.",
            ));
        }
        let names: Vec<String> = ids.iter().map(ToString::to_string).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let selected = self.choose(
            app,
            "Choose a session (resume never repeats signing)",
            &refs,
        )?;
        ids.get(selected)
            .copied()
            .ok_or_else(|| Error::new(ErrorCode::Invalid, "session selection unavailable"))
    }
}
impl Drop for TerminalOwner {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
        if self.active {
            let _ = execute!(
                self.terminal.backend_mut(),
                LeaveAlternateScreen,
                cursor::Show
            );
        }
        signal_hook::low_level::unregister(self.signal);
    }
}
fn terminal_error(_: io::Error) -> Error {
    Error::new(ErrorCode::Terminal, "terminal operation failed")
}
/// Start the interactive product; automation never calls this entry point.
#[implements("FR-007-AC-1", "FR-007-AC-2")]
pub fn run(home: &Path, tool: &OpenSsh) -> Result<()> {
    let mut owner = TerminalOwner::enter()?;
    let mut app = Dashboard { color: ix_cli_kit::streams::ColorChoice::Auto.decide(true, std::env::var_os("NO_COLOR").is_some()),
        detail: "Welcome. Start with Setup to inspect local capabilities, then enroll one signer.\n\nSignet preserves interrupted work. Resume inspects artifacts and never repeats a device operation.\n\nUse the arrow keys and Enter to continue.".into(), ..Dashboard::default() };
    loop {
        owner.render(&app)?;
        if let Event::Key(key) = event::read().map_err(terminal_error)? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            if key.modifiers.contains(event::KeyModifiers::CONTROL)
                && key.code == KeyCode::Char('c')
            {
                break;
            }
            if let Some(action) = app.key(key.code) {
                if action == 7 {
                    break;
                }
                app.scroll = 0;
                let result = action_flow(&mut owner, &mut app, action, home, tool);
                app.scroll = 0;
                app.detail = match result { Ok(detail) => detail, Err(error) => format!("{}\n\nYour existing operation is retained. Choose Status & resume to inspect it.", error) };
            }
        }
    }
    Ok(())
}
fn action_flow(
    owner: &mut TerminalOwner,
    app: &mut Dashboard,
    action: usize,
    home: &Path,
    tool: &OpenSsh,
) -> Result<String> {
    let root = home.join("sessions");
    let policy = LocalPolicy::new(&home.join("policy"));
    match action {
        0 => {
            let report = owner.progress(
                app,
                "Inspecting OpenSSH and provider availability…",
                || workflow::setup(tool),
            )?;
            Ok(format!("READY\n\nOpenSSH: {}\nSoftware: available\nYubiKey: {}\nNative existing identity: {}\nTrusted display: unavailable\n\n{}", report.openssh_version, report.yubikey, report.macos_native_existing_identity, report.next_action))
        }
        1 => {
            let selected = owner.choose(
                app,
                "Choose your signer",
                &[
                    "Software key",
                    "YubiKey · touch",
                    "YubiKey · user verification (PIN or biometric)",
                    "YubiKey · no required touch",
                    "macOS native · import exact existing identity",
                ],
            )?;
            let mode = [
                SignerMode::Software,
                SignerMode::YubikeyTouch,
                SignerMode::YubikeyUv,
                SignerMode::YubikeyNoTouch,
                SignerMode::MacosNative,
            ][selected];
            let principal = owner.ask(app, "Principal to authorize", "operator")?;
            let mut session = workflow::begin_enrollment(&root, tool, mode, &principal)?;
            if mode == SignerMode::MacosNative {
                let handle = owner.ask(app, "Exact existing local native handle path", "")?;
                let public = owner.ask(app, "Exact matching public file path", "")?;
                let reference =
                    owner.ask(app, "Exact CTK identity reference (never a label)", "")?;
                let fingerprint = owner.ask(app, "Expected SHA256 public fingerprint", "")?;
                workflow::run_enrollment(
                    &mut session,
                    tool,
                    PromptMode::LocalTerminal,
                    Some(workflow::NativeImport {
                        handle: Path::new(&handle),
                        public_key: Path::new(&public),
                        identity_reference: &reference,
                        expected_fingerprint: &fingerprint,
                    }),
                )?;
            } else {
                owner.choose(app, "OpenSSH will now own the terminal. Its file-passphrase and FIDO PIN prompts do not echo. Touch is a separate physical action.", &["Continue to OpenSSH", "Cancel"])
                    .and_then(|selected| if selected == 0 { Ok(()) } else { Err(Error::new(ErrorCode::Cancelled, "enrollment cancelled")) })?;
                owner.with_child(|| {
                    workflow::run_enrollment(&mut session, tool, PromptMode::LocalTerminal, None)
                })?;
            }
            let enrolled = owner.progress(
                app,
                "Checking exact public identity and publishing local trust…",
                || workflow::publish_enrollment(&mut session, tool, &policy),
            )?;
            Ok(format!("ENROLLED\n\nPrincipal: {}\nFingerprint: {}\n\nNext: Create a request. Declared class is separate from signature evidence.", enrolled.principal, enrolled.fingerprint))
        }
        2 => {
            let enrollment = policy.snapshot()?.enrollment;
            let purpose = owner.choose(
                app,
                "What are you approving?",
                &[
                    "EA approval",
                    "Manual attestation",
                    "Relay instruction",
                    "CLI command",
                ],
            )?;
            let (first_label, second_label) = [
                ("Repository", "Record ID"),
                ("Criterion", "Record ID"),
                ("Destination lead", "Complete instruction"),
                ("Complete command", "Working directory"),
            ][purpose];
            let first = owner.ask(app, first_label, "")?;
            let second = owner.ask(app, second_label, "")?;
            let purpose = match purpose {
                0 => Purpose::EaApproval {
                    repository: first,
                    record_id: second,
                },
                1 => Purpose::ManualAttestation {
                    criterion: first,
                    record_id: second,
                },
                2 => Purpose::RelayInstruction {
                    destination: first,
                    instruction: second,
                },
                _ => Purpose::CliApproval {
                    command: first,
                    working_directory: second,
                },
            };
            let audience = owner.ask(app, "Expected verifier audience", "local")?;
            let subject_digest = owner.ask(
                app,
                "Subject SHA-256 digest (sha256: followed by 64 hex digits)",
                "",
            )?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::new(ErrorCode::Policy, "system clock precedes epoch"))?
                .as_secs();
            let statement = Statement {
                version: 1,
                purpose,
                audience,
                subject_digest,
                principal: enrollment.principal,
                signer_fingerprint: enrollment.fingerprint,
                request_id: Uuid::new_v4().to_string(),
                nonce: Some(Uuid::new_v4().to_string()),
                issued_at: now,
                expires_at: now.checked_add(300),
            };
            let session =
                owner.progress(app, "Creating an immutable signing request…", || {
                    workflow::begin_request(&root, tool, &policy, statement, Profile::FullV1)
                })?;
            Ok(format!(
                "REQUEST READY\n\n{}\nSession: {}\n\nNext: Sign a request.",
                workflow::signing_text(&session)?,
                session.record().session_id
            ))
        }
        3 | 5 | 6 => {
            let id = owner.select_session(app, &root)?;
            let mut session = Session::open(&root, id)?;
            match action {
                3 => {
                    let text = workflow::signing_text(&session)?;
                    let selected = owner.choose(app, &format!("{text}\nRead the exact action above. OpenSSH will mask file passphrase/PIN; touch is separate."), &["Sign this exact request", "Cancel"])?;
                    if selected != 0 {
                        return Err(Error::new(
                            ErrorCode::Cancelled,
                            "signing cancelled before OpenSSH",
                        ));
                    }
                    owner.with_child(|| { println!("{text}\nOpenSSH owns secret entry. Local file passphrase, FIDO PIN/biometric and touch are distinct.\n"); workflow::sign(&mut session, tool, &policy, PromptMode::LocalTerminal, OperatorAction::Unknown) })?;
                    let report = owner.choose(app, "What interaction do you report? This never changes cryptographic evidence.", &["Unknown / do not record a claim", "I completed the requested interaction", "I attempted cancellation"])?;
                    session.report_action(
                        [
                            OperatorAction::Unknown,
                            OperatorAction::Confirmed,
                            OperatorAction::CancelAttempted,
                        ][report],
                    )?;
                }
                5 => {
                    owner.progress(
                        app,
                        "Reconciling exact existing artifacts; no signing or creation…",
                        || workflow::resume(&mut session, tool, &policy),
                    )?;
                    if session.record().kind == session::OperationKind::Enroll
                        && session
                            .record()
                            .enrollment
                            .as_ref()
                            .is_some_and(|e| e.allowed_signers_digest.is_empty())
                    {
                        let selected = owner.choose(app, "An exact public identity was recovered. Publishing it updates the selected fresh local trust policy; key creation is never repeated.", &["Publish this exact identity", "Leave it for later"])?;
                        if selected == 0 {
                            workflow::publish_enrollment(&mut session, tool, &policy)?;
                        }
                    }
                }
                6 => {
                    let path = owner.ask(app, "Fresh public evidence output path", "")?;
                    let evidence = owner.progress(
                        app,
                        "Reverifying and selecting public evidence fields…",
                        || workflow::export(&mut session, tool, &policy),
                    )?;
                    session::write_new(Path::new(&path), &serde_json::to_vec_pretty(&evidence)?)?;
                    return Ok("PUBLIC EVIDENCE EXPORTED\n\nOnly allowlisted request, signature and observations were included. Keep local trust anchors independently.\n\nNext: return the public response to your requester.".into());
                }
                _ => {}
            }
            Ok(format!(
                "SESSION {}\n\nStage: {:?}\nHuman report: {:?}\n\n{}",
                id,
                session.record().stage,
                session.record().operator_action,
                session.record().pending_action
            ))
        }
        4 => {
            let path = owner.ask(app, "Public response JSON file path", "")?;
            let audience = owner.ask(app, "Independently expected audience", "local")?;
            let response = crate::statement::decode(&session::read_bounded(Path::new(&path))?)?;
            let replay = ReplayStore::new(&home.join("replay"))?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::new(ErrorCode::Policy, "clock precedes epoch"))?
                .as_secs();
            let report = owner.progress(
                app,
                "Checking signature, identity, rendering and replay policy…",
                || workflow::verify(&response, tool, &policy, &audience, now, &replay),
            )?;
            Ok(format!("VERIFICATION\n\nAccepted: {}\nSignature valid: {}\nPrincipal trusted: {}\nUP: {:?}   UV: {:?}\nDisplay digest bound: {}\nTrusted display: unavailable", report.accepted, report.signature_valid, report.principal_trusted, report.user_present, report.user_verified, report.display_digest_bound))
        }
        _ => Err(Error::new(ErrorCode::Invalid, "unknown workflow action")),
    }
}
