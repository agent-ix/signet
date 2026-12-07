// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Keyboard-driven local workflow; OpenSSH exclusively owns secret prompts.
use std::io::{self, Stdout};
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{self, EnterAlternateScreen, LeaveAlternateScreen},
};
use ix_trace_rs::implements;
use ratatui::{backend::CrosstermBackend, Terminal};
use uuid::Uuid;

use crate::acceptance::{self, PolicySources, SystemClock};
use crate::attempt::ChildOutcome;
use crate::capability::KeyCapability;
use crate::enrollment::{EnrollmentPlan, KeyRequest};
use crate::grading::{Grade, SignatureObservation};
use crate::identity::{IdentityPolicy, LocalPolicy, NativeImport};
use crate::interrupt::SurviveInterrupt;
use crate::keys::{CompanionRule, KeyRole, SignerMode};
use crate::openssh::{AuthenticatorClass, OpenSsh};
use crate::replay::ReplayStore;
use crate::session::{self, EnrollStage, OperatorAction, Session, SessionView, SignStage, Stage};
use crate::statement::{Profile, Purpose, Request, Statement, StatementFields, PROTOCOL_VERSION};
use crate::{workflow, Error, ErrorCode, ErrorLayer, Result};

mod signet_art;
mod signet_asset;
mod view;
const FRAME_INTERVAL: Duration = Duration::from_millis(100);
struct AnimationClock {
    last: Instant,
}
impl AnimationClock {
    #[implements("FR-007-AC-8")]
    fn advance(&mut self, now: Instant, tick: &mut usize) {
        if now.saturating_duration_since(self.last) >= FRAME_INTERVAL {
            *tick = tick.wrapping_add(1);
            self.last = now;
        }
    }
}

pub use view::{
    draw, safe_text, Controls, Dashboard, Interaction, Screen, ScreenKind, Section, Tone,
};

/// Back is a UI navigation outcome, distinct from a device or workflow failure.
enum FlowError {
    Back,
    Failed(Error),
}
impl From<Error> for FlowError {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}
type FlowResult<T> = std::result::Result<T, FlowError>;

/// RAII terminal owner. No event-reader thread exists during child secret entry.
pub struct TerminalOwner {
    terminal: Terminal<CrosstermBackend<Stdout>>,
    active: bool,
    _survive: SurviveInterrupt,
    clock: AnimationClock,
}
impl TerminalOwner {
    /// Enter alternate-screen/raw mode, retaining a restoration guard.
    #[implements("FR-007-AC-8")]
    pub fn enter() -> Result<Self> {
        let survive = SurviveInterrupt::hold()?;
        if let Err(error) = terminal::enable_raw_mode() {
            return Err(terminal_error(error));
        }
        if let Err(error) = execute!(io::stdout(), EnterAlternateScreen, cursor::Hide) {
            let _ = terminal::disable_raw_mode();
            return Err(terminal_error(error));
        }
        match Terminal::new(CrosstermBackend::new(io::stdout())) {
            Ok(terminal) => Ok(Self {
                terminal,
                active: true,
                _survive: survive,
                clock: AnimationClock {
                    last: Instant::now(),
                },
            }),
            Err(error) => {
                let _ = terminal::disable_raw_mode();
                let _ = execute!(io::stdout(), LeaveAlternateScreen, cursor::Show);
                Err(terminal_error(error))
            }
        }
    }
    /// Suspend raw/alternate-screen ownership and restore after any child result.
    #[implements("FR-007-AC-3", "FR-007-AC-4", "NFR-001-AC-2", "FR-007-AC-8")]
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
    #[implements("FR-007-AC-8")]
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
        self.clock.last = Instant::now();
        Ok(())
    }
    fn render(&mut self, app: &Dashboard) -> Result<()> {
        self.terminal
            .draw(|frame| draw(frame, app))
            .map_err(terminal_error)?;
        Ok(())
    }
    #[implements("FR-007-AC-8")]
    fn read_event(&mut self, app: &mut Dashboard) -> Result<Option<Event>> {
        let remaining = FRAME_INTERVAL.saturating_sub(self.clock.last.elapsed());
        let input = if event::poll(remaining).map_err(terminal_error)? {
            Some(event::read().map_err(terminal_error)?)
        } else {
            None
        };
        self.clock.advance(Instant::now(), &mut app.tick);
        Ok(input)
    }
    #[implements("FR-007-AC-2", "FR-007-AC-5", "FR-007-AC-8")]
    fn progress<T: Send>(
        &mut self,
        app: &mut Dashboard,
        label: &str,
        operation: impl FnOnce() -> Result<T> + Send,
    ) -> Result<T> {
        app.scroll = 0;
        app.screen = Screen {
            kind: ScreenKind::Progress,
            title: "Working".into(),
            sections: vec![Section::Text(label.into())],
            controls: Controls::Wait,
        };
        let result = std::thread::scope(|scope| {
            let (tx, rx) = mpsc::sync_channel(1);
            scope.spawn(move || {
                let _ = tx.send(operation());
            });
            loop {
                self.render(app)?;
                match rx.recv_timeout(FRAME_INTERVAL) {
                    Ok(result) => break result,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        self.clock.advance(Instant::now(), &mut app.tick)
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        break Err(Error::new(
                            ErrorCode::Storage,
                            ErrorLayer::Terminal,
                            "worker ended without a result",
                        ))
                    }
                }
            }
        });
        result
    }
    #[implements(
        "FR-007-AC-4",
        "FR-007-AC-5",
        "FR-007-AC-6",
        "FR-007-AC-7",
        "FR-007-AC-8"
    )]
    fn ask(&mut self, app: &mut Dashboard, label: &str, default: &str) -> FlowResult<String> {
        app.scroll = 0;
        app.screen = Screen::form(label, default);
        loop {
            self.render(app)?;
            if let Some(Event::Key(key)) = self.read_event(app)? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                match app.interact(key.code) {
                    Interaction::Back => return Err(FlowError::Back),
                    Interaction::Submit => {
                        if let Controls::Input { value } = &app.screen.controls {
                            return Ok(value.clone());
                        }
                    }
                    Interaction::Pending => {}
                }
            }
        }
    }
    #[implements("FR-007-AC-5", "FR-007-AC-6", "FR-007-AC-7")]
    fn choose(&mut self, app: &mut Dashboard, title: &str, options: &[&str]) -> FlowResult<usize> {
        self.choose_screen(
            app,
            Screen::choice(ScreenKind::Choice, title, Vec::new(), options),
        )
    }
    #[implements("FR-007-AC-5", "FR-007-AC-6", "FR-007-AC-7")]
    #[implements("FR-007-AC-8")]
    fn choose_screen(&mut self, app: &mut Dashboard, screen: Screen) -> FlowResult<usize> {
        app.scroll = 0;
        app.screen = screen;
        loop {
            self.render(app)?;
            if let Some(Event::Key(key)) = self.read_event(app)? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                match app.interact(key.code) {
                    Interaction::Back => return Err(FlowError::Back),
                    Interaction::Submit => {
                        if let Controls::Choices { selected, .. } = app.screen.controls {
                            return Ok(selected);
                        }
                    }
                    Interaction::Pending => {}
                }
            }
        }
    }
    #[implements("FR-007-AC-5", "FR-007-AC-7")]
    fn select_session(&mut self, app: &mut Dashboard, root: &Path) -> FlowResult<Uuid> {
        let entries = workflow::list(root)?;
        if entries.is_empty() {
            return Err(Error::new(
                ErrorCode::Interrupted,
                ErrorLayer::Session,
                "No sessions yet. Enroll a signer, then create a request.",
            )
            .into());
        }
        let names: Vec<String> = entries
            .iter()
            .map(|entry| match &entry.summary {
                Some(summary) => format!("{}  {}", entry.session_id, summary.stage.as_str()),
                None => format!("{}  unreadable", entry.session_id),
            })
            .collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let selected = self.choose(
            app,
            "Choose a session (resume never repeats signing)",
            &refs,
        )?;
        let id = entries.get(selected).map(|entry| entry.session_id);
        id.ok_or_else(|| {
            Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Session,
                "session selection unavailable",
            )
            .into()
        })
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
    }
}
fn terminal_error(_: io::Error) -> Error {
    Error::new(
        ErrorCode::Terminal,
        ErrorLayer::Terminal,
        "terminal operation failed",
    )
}
#[implements("FR-007-AC-9")]
fn overview(home: &Path) -> (Screen, usize) {
    match workflow::policy_overview(&LocalPolicy::new(&home.join("policy"))) {
        workflow::PolicyOverview::Signer(principal) => (
            Screen::new(
                ScreenKind::Overview,
                "",
                vec![
                    field("Configured as", principal),
                    Section::Text("Create a request for this configured signer.".into()),
                ],
            ),
            2,
        ),
        workflow::PolicyOverview::Unconfigured => (
            Screen::new(
                ScreenKind::Overview,
                "",
                vec![
                    field("Configured as", "Not configured".into()),
                    Section::Text("Enroll a signer to create your first request.".into()),
                ],
            ),
            1,
        ),
        workflow::PolicyOverview::Verifier(principal) => (
            Screen::new(
                ScreenKind::Overview,
                "",
                vec![
                    field("Trusts", principal),
                    Section::Text("Verify a response from this signer.".into()),
                ],
            ),
            4,
        ),
        workflow::PolicyOverview::Attention(error) => (
            Screen::new(
                ScreenKind::Error,
                "Local policy needs attention",
                vec![
                    status("Local policy", &error.to_string(), Tone::Negative),
                    Section::Text(
                        "Inspect or repair local policy before creating a request.".into(),
                    ),
                ],
            ),
            0,
        ),
    }
}
#[implements("FR-007-AC-5")]
fn field(label: &str, value: String) -> Section {
    Section::Field {
        label: label.into(),
        value,
    }
}
#[implements("FR-007-AC-5")]
fn status(label: &str, value: &str, tone: Tone) -> Section {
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
#[implements("FR-005-AC-6", "FR-007-AC-5", "FR-007-AC-9")]
fn setup_screen(report: &workflow::SetupReport, next: usize) -> Screen {
    let mut screen = Screen::new(
        ScreenKind::Setup,
        "Local capabilities",
        vec![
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
    screen.sections.extend([
        Section::Note(format!(
            "OpenSSH  {}\nTool     {}",
            report.openssh_version,
            report.keygen.display()
        )),
        Section::Text(
            match next {
                1 => "Enroll a signer.",
                2 => "Create a request.",
                _ => "Inspect local policy before continuing.",
            }
            .into(),
        ),
    ]);
    screen
}
#[implements("FR-007-AC-5")]
fn verification_screen(
    accepted: bool,
    grade: Grade,
    signatures: &[SignatureObservation],
) -> Screen {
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
        // Rendering is re-derived before a response decodes, and no route here
        // has a trusted display.
        check("Display digest bound", true),
        check("Trusted display available", false),
    ]);
    Screen::new(ScreenKind::Evidence, "Response verification", sections)
}
#[implements("FR-007-AC-5")]
fn session_screen(record: &session::SessionRecord, refusal: Option<&Error>) -> Screen {
    let summary = workflow::SessionSummary::of(record);
    let tone = match summary.stage {
        Stage::Sign(SignStage::Verified) | Stage::Enroll(EnrollStage::Published) => Tone::Positive,
        Stage::Sign(SignStage::ObservedFailure) | Stage::Enroll(EnrollStage::ObservedFailure) => {
            Tone::Negative
        }
        Stage::Sign(SignStage::AwaitingHuman | SignStage::UnknownInteraction)
        | Stage::Enroll(
            EnrollStage::AwaitingHuman | EnrollStage::UnknownInteraction | EnrollStage::Publishing,
        ) => Tone::Caution,
        Stage::Sign(
            SignStage::NotStarted | SignStage::PartiallySigned | SignStage::ObservedSuccess,
        )
        | Stage::Enroll(
            EnrollStage::NotStarted
            | EnrollStage::PartiallyEnrolled
            | EnrollStage::ObservedSuccess
            | EnrollStage::ReadyToPublish,
        ) => Tone::Neutral,
    };
    let mut sections = vec![
        field("Session", summary.session_id.to_string()),
        status("Stage", summary.stage.as_str(), tone),
        field("Human report", format!("{:?}", summary.operator_action)),
    ];
    if let Some(refusal) = refusal {
        sections.push(status("Observation", &refusal.to_string(), Tone::Negative));
    }
    sections.extend([
        Section::Heading("NEXT ACTION".into()),
        Section::Text(summary.next_action.into()),
    ]);
    Screen::new(ScreenKind::Session, "Saved operation", sections)
}
#[implements("FR-007-AC-4", "FR-007-AC-5", "FR-007-AC-6")]
fn signing_confirmation(text: &str) -> Screen {
    Screen::choice(
        ScreenKind::Confirm,
        "Review the exact request",
        vec![
            Section::Heading("EXACT REQUEST".into()),
            Section::ExactText(text.into()),
            Section::Note("OpenSSH will mask file passphrase/PIN; touch is separate.".into()),
        ],
        &["Sign this exact request", "Back"],
    )
}
#[implements("FR-007-AC-5", "FR-007-AC-7", "FR-007-AC-9")]
fn finish_action(result: FlowResult<Screen>, home: &Path, selected: &mut usize) -> Screen {
    match result {
        Ok(screen) => screen,
        Err(FlowError::Back) => {
            let (screen, next) = overview(home);
            *selected = next;
            screen
        }
        Err(FlowError::Failed(error)) => Screen::new(
            ScreenKind::Error,
            "Operation needs attention",
            vec![
                status("Operation error", &error.to_string(), Tone::Negative),
                Section::Heading("NEXT ACTION".into()),
                Section::Text("Choose Status & resume to inspect any retained operation.".into()),
            ],
        ),
    }
}
/// Start the interactive product; automation never calls this entry point.
#[implements(
    "FR-007-AC-1",
    "FR-007-AC-2",
    "FR-007-AC-7",
    "FR-007-AC-8",
    "FR-007-AC-9"
)]
pub fn run(home: &Path, tool: &OpenSsh, verifier: &PolicySources) -> Result<()> {
    let mut owner = TerminalOwner::enter()?;
    let (screen, selected) = overview(home);
    let mut app = Dashboard {
        selected,
        color: ix_cli_kit::streams::ColorChoice::Auto
            .decide(true, std::env::var_os("NO_COLOR").is_some()),
        screen,
        ..Dashboard::default()
    };
    loop {
        owner.render(&app)?;
        if let Some(Event::Key(key)) = owner.read_event(&mut app)? {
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
                let result = action_flow(&mut owner, &mut app, action, home, tool, verifier);
                app.scroll = 0;
                app.screen = finish_action(result, home, &mut app.selected);
            }
        }
    }
    Ok(())
}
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

#[implements("FR-015-AC-1", "FR-015-AC-2")]
fn route_plan(principal: &str, route: usize) -> Result<EnrollmentPlan> {
    let (_, mode, class) = ROUTES.get(route).copied().ok_or_else(|| {
        Error::new(
            ErrorCode::Invalid,
            ErrorLayer::Request,
            "unknown enrollment route",
        )
    })?;
    let mut primary = KeyRequest::primary(mode);
    if let Some(class) = class {
        primary.declared_class = class;
    }
    let needs_companion =
        CompanionRule::for_primary(Some(mode), primary.declared_class) == CompanionRule::Required;
    let companion = needs_companion.then(|| KeyRequest {
        role: KeyRole::Companion,
        ..KeyRequest::primary(SignerMode::Software)
    });
    EnrollmentPlan::admit(principal, companion.into_iter().chain([primary]))
}

/// What the operator confirms before any key of the plan is created.
#[implements("FR-005-AC-17", "FR-007-AC-5")]
fn enrollment_confirmation(plan: &EnrollmentPlan) -> Screen {
    let mut sections: Vec<Section> = plan.statement().into_iter().map(Section::Text).collect();
    sections.push(Section::Note(
        "OpenSSH will own the terminal. Its file-passphrase and FIDO PIN prompts do not echo. \
         Touch is a separate physical action."
            .into(),
    ));
    Screen::choice(
        ScreenKind::Confirm,
        "Continue to OpenSSH",
        sections,
        &["Continue to OpenSSH", "Back"],
    )
}

#[implements("FR-007-AC-4", "FR-007-AC-5", "FR-007-AC-7", "FR-005-AC-17")]
fn enroll_flow(
    owner: &mut TerminalOwner,
    app: &mut Dashboard,
    root: &Path,
    tool: &OpenSsh,
    policy: &LocalPolicy,
) -> FlowResult<Screen> {
    let labels: Vec<&str> = ROUTES.iter().map(|route| route.0).collect();
    let route = owner.choose(app, "Choose your signer", &labels)?;
    let principal = owner.ask(app, "Principal to authorize", "operator")?;
    let plan = route_plan(&principal, route)?;
    let imports = plan
        .keys()
        .iter()
        .any(|key| key.mode() == SignerMode::MacosNative);
    let mut fields = Vec::new();
    if imports {
        for label in [
            "Exact existing local native handle path",
            "Exact matching public file path",
            "Exact CTK identity reference (never a label)",
            "Expected SHA256 public fingerprint",
        ] {
            fields.push(owner.ask(app, label, "")?);
        }
    }
    if owner.choose_screen(app, enrollment_confirmation(&plan))? != 0 {
        return Err(FlowError::Back);
    }
    let native = match fields.as_slice() {
        [handle, public_key, reference, fingerprint] => Some(NativeImport {
            handle: Path::new(handle),
            public_key: Path::new(public_key),
            identity_reference: reference,
            expected_fingerprint: fingerprint,
        }),
        _ => None,
    };
    let mut session = workflow::begin_enrollment(root, tool, &plan, policy, native.as_ref())?;
    while matches!(
        session.stage(),
        Stage::Enroll(EnrollStage::NotStarted | EnrollStage::PartiallyEnrolled)
    ) {
        let attempt = owner.with_child(|| {
            workflow::enroll_step(&mut session, tool, policy, OperatorAction::Unknown)
        })?;
        if let Some(refusal) = attempt.refusal {
            return Err(refusal.into());
        }
    }
    let enrolled = owner.progress(
        app,
        "Checking exact public identity and publishing local trust…",
        || workflow::publish_enrollment(&mut session, tool, policy),
    )?;
    Ok(Screen::new(
        ScreenKind::Result,
        "Signer enrolled",
        vec![
            field("Principal", enrolled.principal().to_owned()),
            field("Fingerprint", enrolled.primary().public.fingerprint.clone()),
            Section::Heading("NEXT ACTION".into()),
            Section::Text("Create a request.".into()),
            Section::Note("Declared class is separate from signature evidence.".into()),
        ],
    ))
}

/// Sign each remaining step after its own confirmation, recording the report
/// of every attempt that reached OpenSSH.
#[implements("FR-007-AC-3", "FR-007-AC-4", "FR-007-AC-6", "FR-015-AC-8")]
fn sign_flow(
    owner: &mut TerminalOwner,
    app: &mut Dashboard,
    session: &mut Session,
    tool: &OpenSsh,
    policy: &LocalPolicy,
) -> FlowResult<()> {
    loop {
        let text = workflow::signing_text(session)?;
        if owner.choose_screen(app, signing_confirmation(&text))? != 0 {
            return Err(FlowError::Back);
        }
        let attempt = owner.with_child(|| {
            println!("{text}\nOpenSSH owns secret entry. Local file passphrase, FIDO PIN/biometric and touch are distinct.\n");
            workflow::sign_step(session, tool, policy, OperatorAction::Unknown)
        })?;
        if attempt.outcome != Some(ChildOutcome::NotSpawned) {
            let report = owner.choose_screen(
                app,
                Screen::choice(
                    ScreenKind::Choice,
                    "Report your interaction",
                    vec![Section::Note(
                        "This report never changes cryptographic evidence.".into(),
                    )],
                    &[
                        "Unknown / do not record a claim",
                        "I completed the requested interaction",
                        "I attempted cancellation",
                    ],
                ),
            )?;
            session.report_action(
                [
                    OperatorAction::Unknown,
                    OperatorAction::Confirmed,
                    OperatorAction::CancelAttempted,
                ][report],
            )?;
        }
        // A refused signature follows a completed interaction, so the report
        // comes before the refusal.
        if let Some(refusal) = attempt.refusal {
            return Err(refusal.into());
        }
        if attempt.next.is_none() {
            return Ok(());
        }
    }
}

#[implements("FR-007-AC-5", "FR-007-AC-7")]
fn action_flow(
    owner: &mut TerminalOwner,
    app: &mut Dashboard,
    action: usize,
    home: &Path,
    tool: &OpenSsh,
    verifier: &PolicySources,
) -> FlowResult<Screen> {
    let root = home.join("sessions");
    let policy = LocalPolicy::new(&home.join("policy"));
    match action {
        0 => {
            let report = owner.progress(
                app,
                "Inspecting OpenSSH and provider availability…",
                || workflow::setup(tool),
            )?;
            let (local, next) = overview(home);
            app.selected = next;
            let mut screen = setup_screen(&report, next);
            if local.kind == ScreenKind::Error {
                screen.sections.extend(local.sections);
            }
            Ok(screen)
        }
        1 => enroll_flow(owner, app, &root, tool, &policy),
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
                .map_err(|_| {
                    Error::new(
                        ErrorCode::Policy,
                        ErrorLayer::Replay,
                        "system clock precedes epoch",
                    )
                })?
                .as_secs();
            let statement = Statement::try_from(StatementFields {
                version: PROTOCOL_VERSION,
                purpose,
                audience,
                subject_digest,
                principal: enrollment.principal().to_owned(),
                signers: enrollment.signers(),
                request_id: Uuid::new_v4().to_string(),
                nonce: Some(Uuid::new_v4().to_string()),
                issued_at: now,
                expires_at: now.checked_add(300),
            })?;
            let request = Request::new(statement, Profile::FullV2)?;
            let session =
                owner.progress(app, "Creating an immutable signing request…", || {
                    workflow::import_request(&root, tool, &policy, request)
                })?;
            Ok(Screen::new(
                ScreenKind::Result,
                "Request ready",
                vec![
                    field("Session", session.record().session_id.to_string()),
                    Section::Heading("EXACT REQUEST".into()),
                    Section::ExactText(workflow::signing_text(&session)?),
                    Section::Heading("NEXT ACTION".into()),
                    Section::Text("Sign a request.".into()),
                ],
            ))
        }
        3 => {
            let id = owner.select_session(app, &root)?;
            let mut session = Session::open(&root, id)?;
            sign_flow(owner, app, &mut session, tool, &policy)?;
            Ok(session_screen(session.record(), None))
        }
        5 => {
            let id = owner.select_session(app, &root)?;
            let mut session = Session::open(&root, id)?;
            let reconciled = owner.progress(
                app,
                "Reconciling exact existing artifacts; no signing or creation…",
                || workflow::reconcile(&mut session, tool, &policy),
            )?;
            if matches!(
                session.stage(),
                Stage::Enroll(EnrollStage::ReadyToPublish | EnrollStage::Publishing)
            ) {
                let selected = owner.choose_screen(app, Screen::choice(ScreenKind::Confirm, "Publish recovered identity", vec![Section::Text("An exact public identity was recovered. Publishing it updates the selected local trust policy; key creation is never repeated.".into())], &["Publish this exact identity", "Leave it for later"]))?;
                if selected == 0 {
                    workflow::publish_enrollment(&mut session, tool, &policy)?;
                }
            }
            Ok(session_screen(
                session.record(),
                reconciled.refusal.as_ref(),
            ))
        }
        6 => {
            let id = owner.select_session(app, &root)?;
            let session = SessionView::read(&root, id)?;
            let path = owner.ask(app, "Fresh public evidence output path", "")?;
            let evidence = owner.progress(
                app,
                "Reverifying and selecting public evidence fields…",
                || workflow::export(&session, tool, &policy, &verifier.select()?),
            )?;
            session::write_new(
                Path::new(&path),
                &serde_json::to_vec_pretty(&evidence)
                    .map_err(Error::json_at(ErrorLayer::Output))?,
                ErrorLayer::Output,
            )?;
            Ok(Screen::new(
                ScreenKind::Evidence,
                "Public evidence exported",
                vec![
                    field("Output", path),
                    Section::Text(
                        "Only allowlisted request, signature and observations were included."
                            .into(),
                    ),
                    Section::Note("Keep local trust anchors independently.".into()),
                    Section::Heading("NEXT ACTION".into()),
                    Section::Text("Return the public response to your requester.".into()),
                ],
            ))
        }
        4 => {
            let path = owner.ask(app, "Public response JSON file path", "")?;
            let audience = owner.ask(app, "Independently expected audience", "local")?;
            let response = crate::statement::Response::decode(&session::read_bounded(
                Path::new(&path),
                ErrorLayer::Request,
            )?)?;
            let selected = verifier.select()?;
            let receiver = policy.receiver()?;
            let replay = ReplayStore::new(&home.join("replay"))?;
            let verdict = owner.progress(
                app,
                "Checking signature, identity, rendering and replay policy…",
                || {
                    acceptance::accept(
                        &response,
                        &receiver,
                        &selected,
                        &audience,
                        &SystemClock,
                        tool,
                        &replay,
                    )
                },
            )?;
            Ok(verification_screen(
                verdict.accepted(),
                verdict.grade(),
                verdict.signatures(),
            ))
        }
        _ => Err(Error::new(
            ErrorCode::Invalid,
            ErrorLayer::Request,
            "unknown workflow action",
        )
        .into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment::{EnrolledKey, Enrollment, PublicKey};
    use crate::keys::KeyType;
    use crate::openssh::Flags;
    use ix_trace_rs::trace;

    /// The first route is the one a confirmation without a move selects.
    #[test]
    #[trace("FR-015-AC-2", "FR-005-AC-17")]
    fn no_default_route_or_recommendation_takes_the_native_strength_class() {
        use crate::authenticator::AuthenticatorClass as Class;
        let first = route_plan("operator", 0).unwrap();
        assert!(first.keys().iter().all(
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
        for route in 0..ROUTES.len() {
            let plan = route_plan("operator", route).unwrap();
            let limited = plan.keys().iter().any(|key| {
                key.mode() == SignerMode::MacosNative
                    || key.declared_class() == Class::WindowsHelloTpm
            });
            let statement = plan.statement().join("\n");
            assert_eq!(statement.contains("needs a companion key"), limited);
            assert_eq!(plan.keys().companion().is_some(), limited);
        }
    }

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
        let (empty, selected) = overview(home.path());
        assert_eq!(selected, 1);
        assert_eq!(empty.kind, ScreenKind::Overview);
        assert_eq!(
            std::fs::read_dir(home.path()).unwrap().count(),
            0,
            "empty overview created state"
        );
        let policy = configured(home.path());
        let (screen, mut selected) = overview(home.path());
        assert_eq!(selected, 2);
        assert!(screen
            .sections
            .contains(&field("Configured as", "preview-operator".into())));
        assert!(
            !policy.directory().join("lock").exists(),
            "advisory inspection acquired a lock"
        );
        assert!(!home.path().join("never-read-private-handle").exists());
        std::fs::remove_file(policy.directory().join("allowed-signers")).unwrap();
        let attention = finish_action(Err(FlowError::Back), home.path(), &mut selected);
        assert_eq!(attention.kind, ScreenKind::Error);
        assert_eq!(
            selected, 0,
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
                    #[cfg(unix)]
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
    #[trace("FR-007-AC-8")]
    fn animation_clock_is_bounded_and_does_not_catch_up_after_a_pause() {
        let start = Instant::now();
        let mut clock = AnimationClock { last: start };
        let mut tick = 0;
        clock.advance(start + Duration::from_millis(99), &mut tick);
        assert_eq!(tick, 0);
        clock.advance(start + FRAME_INTERVAL, &mut tick);
        assert_eq!(tick, 1);
        clock.advance(start + Duration::from_secs(60), &mut tick);
        assert_eq!(tick, 2, "a pause must not generate catch-up frames");
        clock.advance(start + Duration::from_secs(60), &mut tick);
        assert_eq!(tick, 2);
    }

    #[test]
    #[trace("FR-007-AC-5", "FR-007-AC-9")]
    fn setup_states_do_not_claim_security_key_presence_or_native_enrollment() {
        let route = |key_type: KeyType, capability, reason: Option<&str>| workflow::RouteReport {
            mode: SignerMode::Software,
            key_type,
            tier: key_type.tier(),
            capability,
            reason: reason.map(|message| workflow::Refusal {
                code: "unavailable",
                layer: "tool",
                message: message.to_owned(),
            }),
        };
        let report = workflow::SetupReport {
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
            ],
            macos_native: route(
                KeyType::EcdsaSk,
                KeyCapability::NoFidoProvider,
                Some("missing provider"),
            ),
            macos_native_requires: "needs a companion",
            trusted_display: false,
            next_action: "unused upstream explanation",
        };
        let screen = setup_screen(&report, 1);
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
        let screen = verification_screen(false, Grade::Untrusted, &[observation]);
        let facts: Vec<_> = screen
            .sections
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
        assert!(facts.contains(&("Trusted display available", Tone::Caution, "no")));
    }

    #[test]
    #[trace("FR-007-AC-6", "FR-007-AC-7")]
    fn exact_confirmation_and_back_do_not_flatten_workflow_failures() {
        let home = tempfile::tempdir().unwrap();
        let mut selected = 7;
        let text = "version: 1\ncommand: echo accepted\nspacing:  x  y\n";
        let screen = signing_confirmation(text);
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
            let result = finish_action(Err(FlowError::Back), home.path(), &mut selected);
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
            let result = finish_action(
                Err(Error::new(code, ErrorLayer::Device, "retained device outcome").into()),
                home.path(),
                &mut selected,
            );
            assert_eq!(result.kind, ScreenKind::Error);
            assert!(result.sections.iter().any(|s| matches!(s,
                Section::Status { tone: Tone::Negative, value, .. } if value.contains("retained device outcome"))));
        }
    }
}
