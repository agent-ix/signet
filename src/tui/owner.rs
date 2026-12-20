// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The one owner of the terminal: it draws, reads keys, hands the terminal to
//! OpenSSH and keeps the view's state by the terminal machine.
use std::io::{self, Stdout};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{self, EnterAlternateScreen, LeaveAlternateScreen},
};
use ix_trace_rs::implements;
use ratatui::{backend::CrosstermBackend, Terminal};

use super::host::{UsbMonitor, UsbStatus};
use super::machine::{Facts, Machine, State};
use super::view::form::{Draft, Editor};
use super::view::{draw, Controls, Dashboard, Interaction, Screen, ScreenKind, Section};
use crate::interrupt::SurviveInterrupt;
use crate::openssh::OpenSsh;
use crate::{Error, ErrorCode, ErrorLayer, Result};

pub(super) const FRAME_INTERVAL: Duration = Duration::from_millis(100);
pub(super) struct AnimationClock {
    pub(super) last: Instant,
}
impl AnimationClock {
    #[implements("FR-007-AC-8")]
    pub(super) fn advance(&mut self, now: Instant, tick: &mut usize) {
        if now.saturating_duration_since(self.last) >= FRAME_INTERVAL {
            *tick = tick.wrapping_add(1);
            self.last = now;
        }
    }
}

/// How a flow leaves its normal course. Back is navigation and Quit is the
/// operator's interrupt; neither is a failure.
#[derive(Debug)]
pub(super) enum FlowError {
    Back,
    Quit,
    Failed(Error),
}
impl From<Error> for FlowError {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}
pub(super) type FlowResult<T> = std::result::Result<T, FlowError>;

/// Whether a key is the interrupt that leaves the view.
#[implements("FR-007-AC-13")]
pub(super) fn is_interrupt(key: KeyEvent) -> bool {
    key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c')
}

/// The view's own refusal: the terminal or its machine, never a core decision.
pub(super) fn terminal_refusal(message: &'static str) -> Error {
    Error::new(ErrorCode::Terminal, ErrorLayer::Terminal, message)
}
pub(super) fn terminal_error(_: io::Error) -> Error {
    terminal_refusal("terminal operation failed")
}

/// RAII terminal owner. No event-reader thread exists during child secret entry.
pub struct TerminalOwner {
    terminal: Terminal<CrosstermBackend<Stdout>>,
    _survive: SurviveInterrupt,
    clock: AnimationClock,
    machine: Machine,
    facts: Facts,
    usb: UsbMonitor,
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
                _survive: survive,
                clock: AnimationClock {
                    last: Instant::now(),
                },
                machine: Machine::default(),
                facts: Facts::default(),
                usb: UsbMonitor::default(),
            }),
            Err(error) => {
                let _ = terminal::disable_raw_mode();
                let _ = execute!(io::stdout(), LeaveAlternateScreen, cursor::Show);
                Err(terminal_error(error))
            }
        }
    }
    /// Release keyboard ownership on the alternate screen and restore after any child result.
    #[implements("FR-007-AC-3", "FR-007-AC-4", "NFR-001-AC-2", "FR-007-AC-8")]
    pub fn with_child<T>(&mut self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        self.suspend()?;
        let result = operation();
        self.restore()?;
        result
    }
    #[implements("FR-007-AC-3", "FR-007-AC-4")]
    fn suspend(&mut self) -> Result<()> {
        terminal::disable_raw_mode().map_err(terminal_error)?;
        execute!(
            self.terminal.backend_mut(),
            crossterm::style::ResetColor,
            terminal::Clear(terminal::ClearType::All),
            cursor::MoveTo(0, 0),
            cursor::Show
        )
        .map_err(terminal_error)?;

        Ok(())
    }
    #[implements("FR-007-AC-3", "FR-007-AC-8")]
    fn restore(&mut self) -> Result<()> {
        terminal::enable_raw_mode().map_err(terminal_error)?;
        execute!(
            self.terminal.backend_mut(),
            crossterm::style::ResetColor,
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
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn discard_public_input(&mut self) -> Result<()> {
        while event::poll(Duration::ZERO).map_err(terminal_error)? {
            let _ = event::read().map_err(terminal_error)?;
        }
        Ok(())
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn registration_size(&self) -> Result<ratatui::layout::Size> {
        self.terminal.size().map_err(terminal_error)
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn registration_frame(
        &mut self,
        draw: impl FnOnce(&mut ratatui::Frame<'_>),
    ) -> Result<()> {
        self.terminal.draw(draw).map_err(terminal_error)?;
        Ok(())
    }
    pub(super) fn render(&mut self, app: &Dashboard) -> Result<()> {
        self.terminal
            .draw(|frame| draw(frame, app))
            .map_err(terminal_error)?;
        Ok(())
    }
    #[implements("FR-007-AC-8")]
    pub(super) fn read_event(&mut self, app: &mut Dashboard) -> Result<Option<Event>> {
        let remaining = FRAME_INTERVAL.saturating_sub(self.clock.last.elapsed());
        let input = if event::poll(remaining).map_err(terminal_error)? {
            Some(event::read().map_err(terminal_error)?)
        } else {
            None
        };
        self.clock.advance(Instant::now(), &mut app.tick);
        Ok(input)
    }
    /// A flow the core admitted begins on the dashboard.
    pub(super) fn begin(&mut self) {
        self.facts = Facts {
            operation_offered: true,
            ..Facts::default()
        };
    }
    /// The flow ended; the view is on the dashboard again.
    #[implements("FR-007-AC-3")]
    pub(super) fn end(&mut self) -> Result<()> {
        if self.machine.state() == State::Exited {
            return Ok(());
        }
        self.machine.go(State::Dashboard, self.facts)
    }
    /// Leave from the dashboard.
    pub(super) fn quit(&mut self) -> Result<()> {
        match self.machine.state() {
            State::Exited => Ok(()),
            _ => self.machine.go(State::Exited, self.facts),
        }
    }
    /// Read until the shown form or choice is submitted. Back returns to the
    /// dashboard and the interrupt leaves, each without effect.
    #[implements("FR-007-AC-7", "FR-007-AC-13")]
    fn submitted(&mut self, app: &mut Dashboard) -> FlowResult<()> {
        loop {
            self.render(app)?;
            if let Some(Event::Key(key)) = self.read_event(app)? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                if is_interrupt(key) {
                    self.machine.go(State::Exited, self.facts)?;
                    return Err(FlowError::Quit);
                }
                match app.interact(key.code) {
                    Interaction::Back => return Err(FlowError::Back),
                    Interaction::Submit => {
                        self.facts.input_present = true;
                        return Ok(());
                    }
                    Interaction::Pending => {}
                }
            }
        }
    }
    #[implements(
        "FR-007-AC-4",
        "FR-007-AC-5",
        "FR-007-AC-6",
        "FR-007-AC-7",
        "FR-007-AC-8"
    )]
    pub(super) fn ask(
        &mut self,
        app: &mut Dashboard,
        label: &str,
        hint: &str,
    ) -> FlowResult<String> {
        self.machine.go(State::Entering, self.facts)?;
        app.scroll = 0;
        app.screen = Screen::form(label, "");
        app.screen.sections.push(Section::Note(hint.into()));
        self.submitted(app)?;
        match &app.screen.controls {
            Controls::Input { value } => Ok(value.clone()),
            Controls::Menu | Controls::Choices { .. } | Controls::Wait => Err(FlowError::Back),
        }
    }
    #[implements("FR-007-AC-29")]
    pub(super) fn usb_status(&mut self, tool: &OpenSsh) -> UsbStatus {
        self.usb.refresh(tool)
    }

    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    pub(super) fn set_usb_inventory(&mut self, inventory: fn(&OpenSsh) -> super::host::Usb) {
        self.usb = UsbMonitor::with_inventory(inventory);
    }

    #[implements(
        "FR-007-AC-5",
        "FR-007-AC-6",
        "FR-007-AC-7",
        "FR-007-AC-13",
        "FR-007-AC-29"
    )]
    pub(super) fn edit(
        &mut self,
        app: &mut Dashboard,
        draft: &mut impl Draft,
        tool: Option<&OpenSsh>,
    ) -> FlowResult<()> {
        self.machine.go(State::Entering, self.facts)?;
        app.scroll = 0;
        let mut editor = Editor::default();
        loop {
            let usb = tool
                .filter(|_| editor.shows_yubikey(draft))
                .map(|tool| self.usb_status(tool));
            self.terminal
                .draw(|frame| editor.draw(frame, app, draft, usb))
                .map_err(terminal_error)?;
            let Some(Event::Key(key)) = self.read_event(app)? else {
                continue;
            };
            if key.kind != KeyEventKind::Press {
                continue;
            }
            if is_interrupt(key) {
                self.machine.go(State::Exited, self.facts)?;
                return Err(FlowError::Quit);
            }
            match editor.key(draft, app, key.code) {
                Interaction::Pending => {}
                Interaction::Back => return Err(FlowError::Back),
                Interaction::Submit => {
                    self.facts.input_present = true;
                    return Ok(());
                }
            }
        }
    }
    #[implements("FR-007-AC-7")]
    fn selected(app: &Dashboard) -> FlowResult<usize> {
        match app.screen.controls {
            Controls::Choices { selected, .. } => Ok(selected),
            Controls::Menu | Controls::Input { .. } | Controls::Wait => Err(FlowError::Back),
        }
    }
    #[implements("FR-007-AC-5", "FR-007-AC-6", "FR-007-AC-7", "FR-007-AC-8")]
    pub(super) fn choose_screen(
        &mut self,
        app: &mut Dashboard,
        screen: Screen,
    ) -> FlowResult<usize> {
        self.machine.go(State::Choosing, self.facts)?;
        app.scroll = 0;
        app.screen = screen;
        self.submitted(app)?;
        Self::selected(app)
    }
    /// Show a consequence whose first option is the explicit yes. Any other
    /// answer is Back.
    #[implements("FR-007-AC-3", "FR-007-AC-6", "FR-007-AC-7")]
    pub(super) fn confirm(&mut self, app: &mut Dashboard, screen: Screen) -> FlowResult<()> {
        if self.review(app, screen)? {
            Ok(())
        } else {
            Err(FlowError::Back)
        }
    }
    #[implements("FR-007-AC-3", "FR-007-AC-6", "FR-007-AC-7")]
    pub(super) fn review(&mut self, app: &mut Dashboard, screen: Screen) -> FlowResult<bool> {
        self.facts.operator_confirmed = false;
        self.machine.go(State::Confirming, self.facts)?;
        app.scroll = 0;
        app.screen = screen;
        self.submitted(app)?;
        self.facts.operator_confirmed = Self::selected(app)? == 0;
        if !self.facts.operator_confirmed {
            self.end()?;
            self.begin();
        }
        Ok(self.facts.operator_confirmed)
    }
    /// Give OpenSSH the terminal for one confirmed step.
    #[implements("FR-007-AC-3", "FR-007-AC-4", "NFR-001-AC-2")]
    pub(super) fn hand_off<T>(&mut self, operation: impl FnOnce() -> Result<T>) -> FlowResult<T> {
        self.facts.child_requires_terminal = true;
        self.facts.child_spawned = false;
        self.facts.child_reaped = false;
        self.machine.go(State::HandedOff, self.facts)?;
        // The core operation returns only after any child it spawned is reaped.
        let result = self.with_child(operation);
        self.facts.child_reaped = true;
        match result {
            Ok(value) => {
                self.machine.go(State::Working, self.facts)?;
                Ok(value)
            }
            Err(error) => Err(error.into()),
        }
    }
    /// Run a core operation while drawing progress. An interrupt typed meanwhile
    /// is held until the operation returns, so no save is cut short, and the
    /// view then leaves.
    #[implements("FR-007-AC-2", "FR-007-AC-5", "FR-007-AC-8", "FR-007-AC-13")]
    pub(super) fn progress<T: Send>(
        &mut self,
        app: &mut Dashboard,
        label: &str,
        operation: impl FnOnce() -> Result<T> + Send,
    ) -> FlowResult<T> {
        if self.machine.state() != State::Working {
            self.machine.go(State::Working, self.facts)?;
        }
        app.scroll = 0;
        app.screen = Screen {
            kind: ScreenKind::Progress,
            title: "Working".into(),
            sections: vec![Section::Text(label.into())],
            controls: Controls::Wait,
        };
        let mut interrupted = false;
        let result = std::thread::scope(|scope| {
            let (tx, rx) = mpsc::sync_channel(1);
            scope.spawn(move || {
                let _ = tx.send(operation());
            });
            loop {
                self.render(app)?;
                interrupted |= drained_interrupt()?;
                match rx.recv_timeout(FRAME_INTERVAL) {
                    Ok(result) => break result,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        self.clock.advance(Instant::now(), &mut app.tick)
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        break Err(terminal_refusal("worker ended without a result"))
                    }
                }
            }
        });
        interrupted |= drained_interrupt()?;
        if interrupted {
            self.facts.operation_returned = true;
            self.facts.interrupt_pending = true;
            self.machine.go(State::Exited, self.facts)?;
            return Err(FlowError::Quit);
        }
        Ok(result?)
    }
}
/// Consume what was typed while nothing reads the view, reporting an interrupt.
fn drained_interrupt() -> Result<bool> {
    let mut interrupted = false;
    while event::poll(Duration::ZERO).map_err(terminal_error)? {
        if let Event::Key(key) = event::read().map_err(terminal_error)? {
            interrupted |= key.kind == KeyEventKind::Press && is_interrupt(key);
        }
    }
    Ok(interrupted)
}
impl Drop for TerminalOwner {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
        let _ = execute!(
            self.terminal.backend_mut(),
            crossterm::style::ResetColor,
            LeaveAlternateScreen,
            cursor::Show
        );
    }
}

#[cfg(test)]
mod tests {
    use ix_trace_rs::trace;

    use super::*;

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
}
