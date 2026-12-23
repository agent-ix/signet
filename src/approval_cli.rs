// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The `approval` and `inbox` commands: status lines, the question to the
//! person and nothing else. The core admits, verifies and chooses.
use std::io::BufRead;
use std::time::Duration;

use clap::Subcommand;
use ix_cli_kit::streams::DiagnosticsFormat;
use ix_signet::acceptance::SystemClock;
use ix_signet::interrupt::SurviveInterrupt;
use ix_signet::routing::inbox::{Choice, Inbox, InboxReport, Offer, SourceReport};
use ix_signet::routing::outbox::Waiting;
use ix_signet::routing::{self, Decision, Name};
use ix_signet::session::{OperatorAction, Session};
use ix_signet::statement::{render, Profile};
use ix_signet::workflow::{self, ApprovalAsk, NextStep};
use ix_signet::Result;
use ix_trace_rs::implements;
use serde::Serialize;
use uuid::Uuid;

use super::{diagnose_failure, prompts, sign_all, Cli, Done, Failure, Output, Settings};

/// Pause between two rounds of `inbox review`.
const POLL: Duration = Duration::from_secs(5);

#[derive(Subcommand)]
pub(super) enum ApprovalCommand {
    /// Ask one approver for one exact command and wait. Exit 0 is approved, 10
    /// denied, 11 no answer. Signet does not run the command.
    Request {
        /// The exact command text, at most 256 printable ASCII characters.
        #[arg(long)]
        command: String,
        /// The directory it would run in.
        #[arg(long)]
        working_directory: String,
        /// The audience the person's device expects from this machine.
        #[arg(long)]
        audience: String,
        /// Name of a directory under `<home>/approvers`; optional when there is one.
        #[arg(long)]
        approver: Option<Name>,
        /// What is approved; the command and directory when absent.
        #[arg(long)]
        subject_digest: Option<String>,
        /// Seconds to wait, 1 to 3600.
        #[arg(long, default_value = "300")]
        lifetime: String,
    },
    /// Wait again for a request that is still open.
    Wait {
        #[arg(long)]
        request: Uuid,
    },
    /// Serve one run of a link: one document on stdin, one on stdout.
    Exchange,
}
#[derive(Subcommand)]
pub(super) enum InboxCommand {
    /// Configure which commands may bring requests.
    Source {
        #[command(subcommand)]
        command: SourceCommand,
    },
    /// Ask every source once and list the entries, without their text.
    List,
    /// Show one request at a time and sign the answer you type.
    Review {
        /// Stop after one request, or at once when none waits.
        #[arg(long)]
        once: bool,
    },
}
#[derive(Subcommand)]
pub(super) enum SourceCommand {
    /// Let requests for one audience in from the output of a command.
    Add {
        #[arg(long)]
        name: Name,
        #[arg(long)]
        audience: String,
        /// The absolute program and its arguments, after `--`.
        #[arg(last = true, required = true)]
        program: Vec<String>,
    },
    /// List the configured sources.
    List,
    /// Stop asking one source. Its entries stay.
    Remove {
        #[arg(long)]
        name: Name,
    },
    /// Start the hourly count of one source again.
    Reset {
        #[arg(long)]
        name: Name,
    },
}

/// One status line of a wait. It never names the command or the directory: the
/// person reads those on their own device.
#[derive(Serialize)]
struct Status<'a> {
    status: &'a str,
    request_id: Uuid,
    approver: &'a Name,
    expires_at: u64,
}
#[implements("FR-028-AC-2")]
fn announce(format: DiagnosticsFormat, waiting: &Waiting, status: &str) {
    let line = Status {
        status,
        request_id: waiting.request_id,
        approver: &waiting.approver,
        expires_at: waiting.expires_at,
    };
    let human = format!(
        "{status}: request {}, approver {}, expires at {} (Unix seconds)",
        line.request_id, line.approver, line.expires_at
    );
    let text = match format {
        DiagnosticsFormat::Json => ix_cli_kit::json::encode(&line, false).unwrap_or(human),
        DiagnosticsFormat::Human => human,
    };
    eprintln!("{text}");
}

#[implements("FR-028-AC-1", "FR-028-AC-2", "FR-028-AC-8")]
pub(super) fn approval(
    settings: &Settings,
    format: DiagnosticsFormat,
    command: &ApprovalCommand,
) -> std::result::Result<Done, Failure> {
    // A wrong local setting refuses before a request exists.
    let ready = || -> Result<_> {
        settings.verifier.select()?;
        Ok((settings.tool()?, SurviveInterrupt::hold()?))
    };
    let ((tool, interrupt), waiting) = match command {
        ApprovalCommand::Exchange => {
            let document = routing::read_document(std::io::stdin().lock())?;
            let reply = workflow::answer_exchange(&settings.home, &document)?;
            return Ok(Output::Exchange(Box::new(reply)).into());
        }
        ApprovalCommand::Request {
            command,
            working_directory,
            audience,
            approver,
            subject_digest,
            lifetime,
        } => (
            ready()?,
            workflow::request_approval(
                &settings.home,
                ApprovalAsk {
                    command: command.clone(),
                    working_directory: working_directory.clone(),
                    audience: audience.clone(),
                    approver: approver.as_ref(),
                    subject_digest: subject_digest.clone(),
                    lifetime,
                },
            )?,
        ),
        ApprovalCommand::Wait { request } => (
            ready()?,
            workflow::waiting_approval(&settings.home, *request)?,
        ),
    };
    announce(format, &waiting, "waiting for the approver's device");
    let result = workflow::await_approval(
        &settings.home,
        waiting.request_id,
        &settings.verifier,
        &tool,
        &|| interrupt.interrupted(),
    )?;
    announce(format, &waiting, result.status());
    Ok(Done {
        status: result.exit_code(),
        ..Output::Approval(Box::new(result)).into()
    })
}

#[implements("FR-027-AC-5", "FR-027-AC-6")]
pub(super) fn inbox(
    cli: &Cli,
    settings: &Settings,
    format: DiagnosticsFormat,
    command: &InboxCommand,
) -> std::result::Result<Output, Failure> {
    let sessions = settings.sessions();
    let inbox = Inbox::new(&settings.home, &sessions, &SystemClock);
    Ok(match command {
        InboxCommand::Source { command } => match command {
            SourceCommand::Add {
                name,
                audience,
                program,
            } => Output::Sources(vec![inbox.add_source(
                name.clone(),
                audience.clone(),
                program.clone(),
            )?]),
            SourceCommand::List => Output::Sources(inbox.sources()?),
            SourceCommand::Remove { name } => Output::Sources(inbox.remove_source(name)?),
            SourceCommand::Reset { name } => Output::Sources(vec![inbox.reset_source(name)?]),
        },
        InboxCommand::List => Output::Inbox(report(&inbox, settings)?),
        InboxCommand::Review { once } => {
            workflow::admit_prompts(prompts(cli))?;
            if !once {
                say("Waiting for requests; press Ctrl-C to leave\n")?;
            }
            let mut said = String::new();
            loop {
                let asked = round(settings, &inbox, format, *once, &mut said)?;
                if *once {
                    break Output::Inbox(report(&inbox, settings)?);
                }
                if !asked {
                    std::thread::sleep(POLL);
                }
            }
        }
    })
}
fn report(inbox: &Inbox<'_>, settings: &Settings) -> Result<InboxReport> {
    Ok(InboxReport {
        sources: inbox.sync(&settings.policy())?,
        entries: inbox.list()?,
    })
}

/// Say what is wrong with each source, in words that name no request.
#[implements("FR-027-AC-4")]
fn describe(sources: &[SourceReport]) -> String {
    let mut lines = String::new();
    for source in sources {
        if !source.reached {
            lines.push_str(&format!("Source {} cannot be reached\n", source.source));
        }
        for (held, count) in &source.held_back {
            lines.push_str(&format!(
                "Source {}: {count} held back, {}\n",
                source.source,
                held.describe()
            ));
        }
    }
    lines
}
fn say(text: &str) -> Result<()> {
    workflow::show(text)
}

/// Ask every source, then the person about at most one request. Says whether
/// anything was asked.
#[implements("FR-027-AC-6", "FR-027-AC-8")]
fn round(
    settings: &Settings,
    inbox: &Inbox<'_>,
    format: DiagnosticsFormat,
    once: bool,
    said: &mut String,
) -> std::result::Result<bool, Failure> {
    let sources = describe(&inbox.sync(&settings.policy())?);
    if sources != *said {
        say(&sources)?;
        *said = sources;
    }
    let Some(offer) = inbox.next()? else {
        return Ok(false);
    };
    let Some(choice) = ask(&offer)? else {
        return Err(workflow::input_ended().into());
    };
    match choice {
        Choice::Dismiss => inbox.dismiss(offer)?,
        Choice::Sign(decision) => match answer(settings, inbox, &offer, decision) {
            Err(failure) if !once => {
                // The next round offers what the attempt left.
                diagnose_failure(format, failure);
            }
            outcome => outcome?,
        },
    }
    Ok(true)
}
/// Show one request and read one word. What the person's own configuration says
/// stands apart from the text that is signed.
#[implements("FR-027-AC-6")]
fn ask(offer: &Offer) -> Result<Option<Choice>> {
    let question = offer.question();
    say(&format!(
        "\nSource: {} (your configured connection; Signet has not authenticated the machine or \
         who on it asked)\nAlso waiting: {}\n\n{}\n",
        offer.source(),
        offer.also_waiting(),
        render(offer.request().statement(), Profile::FullV2)?
    ))?;
    loop {
        workflow::discard_typed_input()?;
        say(&format!("Type {}: ", question.words()))?;
        let mut line = String::new();
        let read = std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(workflow::unreadable_input)?;
        if read == 0 {
            return Ok(None);
        }
        if let Some(choice) = question.answer(&line) {
            return Ok(Some(choice));
        }
    }
}
/// Sign one answer, or go on with the attempt that is there. Typing `continue`
/// is the person's explicit request to try again.
#[implements("FR-027-AC-7", "FR-027-AC-9")]
fn answer(
    settings: &Settings,
    inbox: &Inbox<'_>,
    offer: &Offer,
    decision: Decision,
) -> std::result::Result<(), Failure> {
    let policy = settings.policy();
    let tool = settings.tool()?;
    let mut session: Session = inbox.choose(offer, decision, &tool, &policy)?;
    if workflow::next_step(&session) == NextStep::Reconcile {
        workflow::reconcile(&mut session, &tool, &policy)?;
    }
    if workflow::next_step(&session) == NextStep::Reconcile {
        workflow::retry(&mut session)?;
    }
    if workflow::next_step(&session) == NextStep::Sign {
        sign_all(&mut session, &tool, &policy, OperatorAction::Unknown)?;
    }
    Ok(())
}
