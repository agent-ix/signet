// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Terminal-owned registration. A scoped flow can only change the checklist
//! through a newly read core summary.
mod input;
mod render;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::time::{Duration, Instant};

use ix_trace_rs::implements;
use uuid::Uuid;

use self::input::{Input, Key};
use self::render::{Action, Page};
use super::flows::View;
use super::host::UsbStatus;
use super::owner::{terminal_refusal, FlowError, FlowResult, TerminalOwner};
use super::screens;
use super::view::{Screen, ScreenKind, Section};
use crate::enrollment::{EnrollmentPlan, PublicKey};
use crate::identity::NativeImport;
use crate::openssh::OpenSsh;
use crate::registration::{Event, Reply, Secret};
use crate::workflow::registration::{
    self as core, Phase, PolicyFile, Registration, RegistrationSummary,
};
use crate::{Error, ErrorCode, ErrorLayer, Result};

struct Display<'a> {
    owner: &'a mut TerminalOwner,
    input: Input,
    color: bool,
    probe: Option<&'a OpenSsh>,
    details: bool,
    scroll: u16,
    painted: Option<(ratatui::layout::Size, Option<UsbStatus>)>,
}

impl<'a> Display<'a> {
    fn new(owner: &'a mut TerminalOwner, color: bool, probe: Option<&'a OpenSsh>) -> Result<Self> {
        owner.discard_public_input()?;
        Ok(Self {
            owner,
            input: Input::enter()?,
            color,
            probe,
            details: false,
            scroll: 0,
            painted: None,
        })
    }

    fn boundary(&mut self) -> FlowResult<()> {
        self.scroll = 0;
        self.painted = None;
        let cleared = self.input.boundary();
        self.boundary_result(cleared)
    }

    fn boundary_result(&self, result: Result<()>) -> FlowResult<()> {
        if self.input.interrupted_boundary {
            return Err(FlowError::Quit);
        }
        Ok(result?)
    }

    fn present(
        &mut self,
        summary: &RegistrationSummary,
        action: Action,
        mask: Option<usize>,
        warning: Option<&str>,
    ) -> Result<()> {
        self.scroll = 0;
        self.painted = None;
        self.frame(summary, action, mask, warning, true)
    }

    fn draw(
        &mut self,
        summary: &RegistrationSummary,
        action: Action,
        mask: Option<usize>,
        warning: Option<&str>,
    ) -> Result<()> {
        self.frame(summary, action, mask, warning, false)
    }

    #[implements("FR-007-AC-29")]
    fn frame(
        &mut self,
        summary: &RegistrationSummary,
        action: Action,
        mask: Option<usize>,
        warning: Option<&str>,
        new_epoch: bool,
    ) -> Result<()> {
        let usb = self
            .probe
            .filter(|_| render::shows_yubikey(&summary.plan, &summary.recorded, action))
            .map(|tool| self.owner.usb_status(tool));
        let snapshot = (self.owner.registration_size()?, usb);
        if self.painted == Some(snapshot) {
            return Ok(());
        }
        self.painted = Some(snapshot);
        let observation = summary.publication.as_ref().map(|proof| {
            format!(
                "Allowed-signers  {}\nEnrollment  {}",
                policy_status(proof.allowed_signers),
                policy_status(proof.enrollment),
            )
        });
        let page = Page {
            plan: &summary.plan,
            recorded: &summary.recorded,
            destination: &summary.destination.to_string_lossy(),
            observation: observation.as_deref(),
            usb,
            action,
            mask,
            warning,
            details: self.details,
            scroll: self.scroll,
            color: self.color,
        };
        let owner = &mut self.owner;
        let mut paint = || owner.registration_frame(|frame| render::draw(frame, &page));
        if new_epoch {
            self.input.present(paint)
        } else {
            paint()
        }
    }

    fn navigate(&mut self, key: Option<Key>) {
        match key {
            Some(Key::Details) => {
                self.details = !self.details;
                self.scroll = 0;
            }
            Some(Key::Up) => self.scroll = self.scroll.saturating_sub(1),
            Some(Key::Down) => self.scroll = self.scroll.saturating_add(1),
            _ => return,
        }
        self.painted = None;
    }

    #[implements("FR-007-AC-13")]
    fn after_work<T>(&mut self, result: Result<T>) -> FlowResult<Result<T>> {
        if self.input.pending_interrupt()? {
            return Err(FlowError::Quit);
        }
        Ok(result)
    }

    fn public(
        &mut self,
        summary: &RegistrationSummary,
        action: Action,
        warning: Option<&str>,
    ) -> FlowResult<Command> {
        let presented = self.present(summary, action, None, warning);
        self.boundary_result(presented)?;
        loop {
            self.draw(summary, action, None, warning)?;
            let key = self.input.next()?;
            match key {
                Some(Key::Cancel) => return Ok(Command::Back),
                Some(Key::Interrupt) => return Err(FlowError::Quit),
                Some(Key::Enter)
                    if matches!(
                        action,
                        Action::Review
                            | Action::Resume
                            | Action::Publish
                            | Action::ContinuePublication
                            | Action::Registered
                            | Action::Archived
                    ) =>
                {
                    return Ok(Command::Accept);
                }
                Some(Key::Character('r' | 'R'))
                    if matches!(
                        action,
                        Action::Recovery | Action::Stopping | Action::ContinuePublication
                    ) =>
                {
                    return Ok(Command::Reconcile);
                }
                Some(Key::Character('a' | 'A'))
                    if matches!(action, Action::Recovery | Action::ContinuePublication) =>
                {
                    return Ok(Command::Archive);
                }
                _ => self.navigate(key),
            }
        }
    }
}

enum Command {
    Back,
    Accept,
    Archive,
    Reconcile,
}

#[implements("FR-007-AC-26", "FR-007-AC-28")]
pub(super) fn start(
    view: &mut View<'_, '_>,
    tool: &OpenSsh,
    plan: &EnrollmentPlan,
    native: Option<&NativeImport<'_>>,
) -> FlowResult<Screen> {
    let home = view.selected.home;
    let policy = &view.selected.policy;
    let checked = match core::check_plan(tool, plan, policy) {
        Ok(path) => path,
        Err(refusal) => {
            let mut public = vec![screens::field("Signer name", plan.principal())];
            public.extend(plan.statement().into_iter().map(Section::Text));
            public.push(screens::field(
                "Policy",
                policy.directory().display().to_string(),
            ));
            public.push(screens::error_section("Registration unavailable", &refusal));
            view.owner.choose_screen(
                view.app,
                Screen::choice(ScreenKind::Choice, "Review registration", public, &["Back"]),
            )?;
            return Err(FlowError::Back);
        }
    };

    let mut display = Display::new(view.owner, view.app.color, Some(tool))?;
    let draft = RegistrationSummary {
        id: Uuid::nil(),
        plan: plan.clone(),
        destination: checked.clone(),
        recorded: Vec::new(),
        phase: Phase::Unstarted,
        publication: None,
    };
    if !matches!(
        display.public(&draft, Action::Review, None)?,
        Command::Accept
    ) {
        return Err(FlowError::Back);
    }
    let policy = crate::identity::LocalPolicy::new(&checked);
    let mut session =
        display.after_work(Registration::create(home, tool, plan, &policy, native))??;
    complete(&mut display, tool, &mut session, true)
}

#[implements("FR-007-AC-26", "FR-007-AC-28")]
pub(super) fn resume(view: &mut View<'_, '_>, id: Uuid) -> FlowResult<Screen> {
    let tool = view.selected.tool()?;
    let mut session = Registration::open(view.selected.home, id)?;
    let mut display = Display::new(view.owner, view.app.color, Some(&tool))?;
    complete(&mut display, &tool, &mut session, false)
}

fn standby(phase: Phase) -> Action {
    match phase {
        Phase::Unstarted => Action::Resume,
        Phase::Stopping => Action::Stopping,
        Phase::Recovery => Action::Recovery,
        Phase::ReadyToPublish => Action::Publish,
        Phase::Publishing => Action::ContinuePublication,
        Phase::Published => Action::Registered,
        Phase::Archived => Action::Archived,
    }
}

#[implements("FR-007-AC-26", "FR-007-AC-28")]
fn complete(
    display: &mut Display<'_>,
    tool: &OpenSsh,
    session: &mut Registration,
    mut confirmed: bool,
) -> FlowResult<Screen> {
    let mut warning = None;
    loop {
        let summary = session.summary()?;
        let action = standby(summary.phase);
        let command = if action == Action::Resume && confirmed {
            Command::Accept
        } else {
            display.public(&summary, action, warning)?
        };
        match (action, command) {
            (Action::Registered, _) => return Ok(registered(&summary)),
            (Action::Archived, _) => {
                return Ok(screens::result(
                    "Registration archived",
                    Vec::new(),
                    "Choose another action.",
                ))
            }
            (_, Command::Back) => return Err(FlowError::Back),
            (Action::Resume, Command::Accept) => {
                warning = attempt(display, &summary, |interact, cancelled| {
                    session.step(tool, interact, cancelled)
                })?
                .err()
                .map(|error| refusal(&error));
                confirmed = warning.is_none();
            }
            (Action::Publish | Action::ContinuePublication, Command::Accept) => {
                let presented = display.present(&summary, Action::Publishing, None, None);
                display.boundary_result(presented)?;
                warning = display
                    .after_work(session.publish(tool))?
                    .err()
                    .map(|error| refusal(&error));
            }
            (_, Command::Reconcile) => {
                warning = display
                    .after_work(session.reconcile(tool))?
                    .err()
                    .map(|error| refusal(&error));
                confirmed = false;
            }
            (_, Command::Archive) => {
                warning = display
                    .after_work(session.archive())?
                    .err()
                    .map(|error| refusal(&error));
            }
            (_, Command::Accept) => return Err(FlowError::Back),
        }
    }
}

fn fingerprint_fields(recorded: &[PublicKey]) -> impl Iterator<Item = Section> + '_ {
    recorded.iter().map(|key| {
        screens::field(
            &format!("{:?} fingerprint", key.role),
            key.fingerprint.clone(),
        )
    })
}

fn registered(summary: &RegistrationSummary) -> Screen {
    let mut sections = vec![screens::field("Signer name", summary.plan.principal())];
    sections.extend(fingerprint_fields(&summary.recorded));
    sections.push(screens::field(
        "Policy",
        summary.destination.display().to_string(),
    ));
    screens::result(
        "Registered",
        sections,
        "Compare fingerprints with your verifier.",
    )
}

const fn policy_status(status: PolicyFile) -> &'static str {
    match status {
        PolicyFile::Missing => "Missing",
        PolicyFile::Exact => "Exact",
        PolicyFile::Conflicting => "Conflicting",
    }
}

fn refusal(error: &Error) -> &'static str {
    match (error.code, error.layer) {
        (ErrorCode::Terminal, _) => "Terminal input unavailable.",
        (ErrorCode::Cancelled, _) => "Registration cancelled.",
        (ErrorCode::Interrupted, _) => "Registration was interrupted.",
        (ErrorCode::Timeout, _) => "Registration timed out.",
        (ErrorCode::Identity, ErrorLayer::Device) => "The security key rejected the PIN.",
        (ErrorCode::Unqualified | ErrorCode::Unavailable, _) => "Registration route unavailable.",
        (ErrorCode::AttemptFailed, ErrorLayer::Device | ErrorLayer::Provider) => {
            "The security key didn’t complete registration."
        }
        (ErrorCode::Artifact, ErrorLayer::Policy | ErrorLayer::Output) => "Policy files conflict.",
        (_, _) => "Registration could not be verified.",
    }
}

struct Prompt {
    event: Event,
    deadline: Instant,
    reply: SyncSender<Reply>,
}

fn ask_worker_ui(
    requests: &SyncSender<Prompt>,
    event: Event,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> Reply {
    let (reply, response) = mpsc::sync_channel(1);
    if cancelled.load(Ordering::Acquire)
        || Instant::now() >= deadline
        || requests
            .try_send(Prompt {
                event,
                deadline,
                reply,
            })
            .is_err()
    {
        return Reply::Cancel;
    }
    while !cancelled.load(Ordering::Acquire) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match response.recv_timeout(remaining.min(Duration::from_millis(25))) {
            Ok(reply) if Instant::now() < deadline && !cancelled.load(Ordering::Acquire) => {
                return reply;
            }
            Ok(_) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
    Reply::Cancel
}

#[implements("FR-007-AC-13", "FR-007-AC-27", "FR-007-AC-28")]
fn attempt(
    display: &mut Display<'_>,
    summary: &RegistrationSummary,
    run: impl FnOnce(&mut dyn FnMut(Event, Instant) -> Reply, &AtomicBool) -> Result<()> + Send,
) -> FlowResult<Result<()>> {
    display.boundary()?;
    let cancelled = AtomicBool::new(false);
    let attempt = Attempt::new(display, summary, &cancelled)?;
    let outcome = std::thread::scope(|scope| {
        let (requests, prompts) = mpsc::sync_channel(1);
        let (finish, result) = mpsc::sync_channel(1);
        let token = &cancelled;
        scope.spawn(move || {
            let outcome = run(
                &mut |event, deadline| ask_worker_ui(&requests, event, deadline, token),
                token,
            );
            let _ = finish.send(outcome);
        });

        let outcome = attempt.run(&prompts, &result);
        cancelled.store(true, Ordering::Release);
        drop(prompts);
        outcome
    });
    // Scope exit waits for the core's teardown even if the terminal failed.
    if display.input.interrupted_boundary
        || (outcome.is_ok() && display.input.pending_interrupt()?)
    {
        return Err(FlowError::Quit);
    }
    outcome
}

fn locked_secret() -> Result<Secret> {
    Secret::try_new().ok_or_else(|| terminal_refusal("cannot lock registration credential entry"))
}

struct Attempt<'v, 'a> {
    display: &'v mut Display<'a>,
    summary: &'v RegistrationSummary,
    cancelled: &'v AtomicBool,
    action: Action,
    quit: bool,
    warning: Option<&'static str>,
    prompt: Option<SyncSender<Reply>>,
    deadline: Option<Instant>,
    first: Option<Secret>,
    confirmation: Option<Secret>,
    secret: Secret,
}
impl<'v, 'a> Attempt<'v, 'a> {
    fn new(
        display: &'v mut Display<'a>,
        summary: &'v RegistrationSummary,
        cancelled: &'v AtomicBool,
    ) -> Result<Self> {
        Ok(Self {
            display,
            summary,
            cancelled,
            action: Action::Prepare,
            quit: false,
            warning: None,
            prompt: None,
            deadline: None,
            first: None,
            confirmation: None,
            secret: locked_secret()?,
        })
    }

    fn transition(&mut self, action: Action, warning: Option<&'static str>) -> Result<()> {
        self.action = action;
        self.warning = warning;
        self.secret.clear();
        self.display
            .present(self.summary, action, self.mask(), warning)
    }

    fn mask(&self) -> Option<usize> {
        matches!(
            self.action,
            Action::FilePassphrase | Action::ConfirmPassphrase | Action::Pin
        )
        .then(|| self.secret.len())
    }

    fn draw(&mut self) -> Result<()> {
        let mask = self.mask();
        self.display
            .draw(self.summary, self.action, mask, self.warning)
    }

    fn run(
        mut self,
        prompts: &Receiver<Prompt>,
        result: &Receiver<Result<()>>,
    ) -> FlowResult<Result<()>> {
        loop {
            match result.try_recv() {
                Ok(_) if self.quit => return Err(FlowError::Quit),
                Ok(result) => return Ok(result),
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    return Err(terminal_refusal("registration ended without a result").into());
                }
            }
            if let Ok(prompt) = prompts.try_recv() {
                self.deadline = Some(prompt.deadline);
                if self.cancelled.load(Ordering::Acquire) || self.expired() {
                    let _ = prompt.reply.send(Reply::Cancel);
                } else {
                    self.event(prompt)?;
                }
            }
            self.draw()?;
            let key = self.display.input.next()?;
            if matches!(key, Some(Key::Interrupt)) {
                self.quit = true;
                self.cancelled.store(true, Ordering::Release);
                self.stop(None)?;
            } else if self.expired() && self.action != Action::Cancelling {
                self.stop(Some("Registration timed out."))?;
            } else if let Some(key) = key {
                self.key(key)?;
            }
        }
    }

    fn expired(&self) -> bool {
        self.deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
    }

    fn stop(&mut self, warning: Option<&'static str>) -> Result<()> {
        self.first = None;
        self.confirmation = None;
        self.secret.clear();
        self.action = Action::Cancelling;
        self.warning = warning;
        if let Some(prompt) = self.prompt.take() {
            let _ = prompt.send(Reply::Cancel);
        }
        self.display.painted = None;
        self.draw()
    }

    fn event(&mut self, prompt: Prompt) -> Result<()> {
        match prompt.event {
            Event::RequestPassphrase => {
                self.prompt = Some(prompt.reply);
                self.transition(Action::FilePassphrase, None)?;
            }
            Event::ConfirmPassphrase => {
                let answer = self
                    .confirmation
                    .take()
                    .map_or(Reply::Cancel, Reply::Secret);
                let _ = prompt.reply.send(answer);
            }
            Event::RequestPin => {
                self.prompt = Some(prompt.reply);
                self.transition(Action::PinReady, None)?;
            }
            Event::ProviderCallStarted => {
                self.transition(Action::Device, None)?;
                let _ = prompt.reply.send(Reply::Continue);
            }
            Event::ProviderComplete | Event::Checking => {
                self.transition(Action::Checking, None)?;
                let _ = prompt.reply.send(Reply::Continue);
            }
        }
        Ok(())
    }

    fn key(&mut self, key: Key) -> Result<()> {
        match key {
            Key::Cancel if self.action != Action::Cancelling => {
                self.cancelled.store(true, Ordering::Release);
                self.stop(None)?;
            }
            Key::Pin if self.action == Action::PinReady => self.transition(Action::Pin, None)?,
            key if matches!(
                self.action,
                Action::FilePassphrase | Action::ConfirmPassphrase | Action::Pin
            ) =>
            {
                self.secret_key(key)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn secret_key(&mut self, key: Key) -> Result<()> {
        match key {
            Key::Character(mut character) => {
                if !self.secret.push(character) {
                    self.warning = Some("Entry length limit reached.");
                }
                use zeroize::Zeroize;
                character.zeroize();
            }
            Key::Backspace => {
                self.secret.pop();
            }
            Key::Enter => self.submit()?,
            _ => return Ok(()),
        }
        self.display.painted = None;
        Ok(())
    }

    fn submit(&mut self) -> Result<()> {
        let entry = std::mem::replace(&mut self.secret, locked_secret()?);
        match self.action {
            Action::FilePassphrase if entry.is_empty() => {
                self.transition(
                    Action::FilePassphrase,
                    Some("Enter a nonempty file passphrase."),
                )?;
            }
            Action::FilePassphrase => {
                self.first = Some(entry);
                self.transition(Action::ConfirmPassphrase, None)?;
            }
            Action::ConfirmPassphrase => {
                if let Some(first) = self.first.take().filter(|first| first.matches(&entry)) {
                    self.confirmation = Some(entry);
                    self.answer(first)?;
                } else {
                    self.transition(
                        Action::FilePassphrase,
                        Some("Passphrases differ. Try again."),
                    )?;
                }
            }
            Action::Pin if entry.is_empty() => {
                self.transition(Action::Pin, Some("Enter a nonempty security key PIN."))?;
            }
            Action::Pin => self.answer(entry)?,
            _ => {}
        }
        Ok(())
    }

    fn answer(&mut self, entry: Secret) -> Result<()> {
        self.transition(Action::Prepare, None)?;
        if let Some(prompt) = self.prompt.take() {
            let _ = prompt.send(Reply::Secret(entry));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
