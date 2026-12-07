// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Signet command line and interactive terminal entry point.
#![forbid(unsafe_code)]
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{CommandFactory, Parser, Subcommand};
use ix_cli_kit::{
    config,
    exit::Outcome,
    streams::{self, ColorChoice, Diagnostics, DiagnosticsFormat, Record},
};
use ix_signet::{
    acceptance::{self, AcceptanceVerdict, PolicySources, SystemClock},
    enrollment::{Enrollment, EnrollmentPlan, KeyRequest},
    identity::{LocalPolicy, NativeImport},
    keys::{KeyRole, SignerMode},
    openssh::{AuthenticatorClass, OpenSsh},
    replay::ReplayStore,
    session::{self, EnrollStage, OperatorAction, Session, SessionView, SignStage, Stage},
    statement::{self, Profile, Request, Response, Statement},
    workflow::{
        self, ArchivedSession, EvidenceExport, Reconciled, SessionEntry, SessionSummary,
        SetupReport,
    },
    Error, ErrorCode, ErrorLayer, Result,
};
use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " source ",
    env!("SIGNET_SOURCE_REVISION"),
    " ",
    env!("SIGNET_SOURCE_STATE")
);
#[derive(Parser)]
#[command(name = "signet", version = VERSION, before_help = concat!("Signet ", env!("CARGO_PKG_VERSION")), about = "Understand, sign and resume exact approval requests", color = clap::ColorChoice::Never)]
struct Cli {
    /// Stable JSON stdout and JSON diagnostics; never a TUI or secret prompt.
    #[arg(long, global = true)]
    json: bool,
    /// Plain terminal output, without alternate screen or spinners.
    #[arg(long, global = true)]
    plain: bool,
    /// Private state directory (flag > SIGNET_HOME > config > ~/.signet).
    #[arg(long, global = true)]
    home: Option<PathBuf>,
    /// Explicit JSON config file; malformed/missing named config refuses.
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// Selected ssh-keygen (flag > SIGNET_KEYGEN > config > /usr/bin/ssh-keygen).
    #[arg(long, global = true)]
    keygen: Option<PathBuf>,
    /// Verifier policy file (flag > SIGNET_VERIFIER_POLICY > config > built in).
    #[arg(long, global = true)]
    verifier_policy: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Commands>,
}
#[derive(Subcommand)]
enum Commands {
    /// Inspect prerequisites and explicit capability limits; no installation.
    Setup,
    /// Generate a signer's keys, or import an exact existing native identity.
    Enroll(EnrollArguments),
    /// Build an immutable request from a strict statement JSON file.
    Request {
        #[arg(long)]
        statement: PathBuf,
        #[arg(long, value_enum, default_value = "full-v2")]
        profile: Profile,
        /// Write the bare Request to a fresh file for transport.
        #[arg(long)]
        output: PathBuf,
    },
    /// Sign one pending session, or import a strict file-routed Request once.
    Sign {
        #[arg(long, conflicts_with = "request", required_unless_present = "request")]
        session: Option<Uuid>,
        #[arg(long, conflicts_with = "session")]
        request: Option<PathBuf>,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long, value_enum, default_value = "unknown")]
        reported_action: OperatorAction,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Return a failed or unknown signing attempt without a signature.
    Retry {
        #[arg(long)]
        session: Uuid,
    },
    /// Move a session out of the listing; nothing in it is removed.
    Archive {
        #[arg(long)]
        session: Uuid,
    },
    /// Verify and consume relay/CLI nonce with independently configured policy.
    Verify {
        #[arg(long)]
        response: PathBuf,
        #[arg(long)]
        audience: String,
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    /// Inspect a durable session without executing commands or exposing paths.
    Status {
        #[arg(long)]
        session: Option<Uuid>,
    },
    /// Reconcile artifacts only; never retries key generation or signing.
    Resume {
        #[arg(long)]
        session: Uuid,
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    /// Export the fixed public evidence schema after reverification.
    Evidence {
        #[command(subcommand)]
        command: EvidenceCommand,
    },
}
#[derive(clap::Args)]
struct EnrollArguments {
    #[arg(long, value_enum, default_value = "software")]
    mode: SignerMode,
    /// Declared authenticator class; the mode's own class when absent.
    #[arg(long, value_enum)]
    class: Option<AuthenticatorClass>,
    /// Add a passphrase-protected post-quantum companion key.
    #[arg(long)]
    companion: bool,
    #[arg(long, required_unless_present = "session")]
    principal: Option<String>,
    /// Continue a saved enrollment without recreating a key.
    #[arg(long, conflicts_with = "principal")]
    session: Option<Uuid>,
    /// Fresh policy directory; defaults to the selected home/policy.
    #[arg(long)]
    policy: Option<PathBuf>,
    #[arg(long, requires_all = ["public_key", "identity", "fingerprint"])]
    handle: Option<PathBuf>,
    #[arg(long)]
    public_key: Option<PathBuf>,
    #[arg(long)]
    identity: Option<String>,
    #[arg(long)]
    fingerprint: Option<String>,
}
#[derive(Subcommand)]
enum EvidenceCommand {
    /// Public request/signature/observations only, no directory archiving.
    Export {
        #[arg(long)]
        session: Uuid,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        output: Option<PathBuf>,
    },
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    home: Option<PathBuf>,
    keygen: Option<PathBuf>,
    verifier_policy: Option<PathBuf>,
}
struct Settings {
    home: PathBuf,
    tool: PathBuf,
    verifier: PolicySources,
}
#[derive(Serialize)]
struct EnrollmentResult {
    session_id: Uuid,
    fingerprint: String,
    principal: String,
    declared_class: ix_signet::openssh::AuthenticatorClass,
}
#[derive(Serialize)]
#[serde(untagged)]
enum Output {
    Setup(SetupReport),
    Enrollment(EnrollmentResult),
    Request(Request),
    Response(Response),
    Verification(Box<AcceptanceVerdict>),
    Session(SessionSummary),
    Sessions(Vec<SessionEntry>),
    Reconciled(Box<Reconciled>),
    Archived(ArchivedSession),
    Evidence(Box<EvidenceExport>),
}
#[implements("FR-006-AC-3")]
fn settings(cli: &Cli) -> Result<Settings> {
    let file: FileConfig = if let Some(path) = &cli.config {
        if std::fs::metadata(path)
            .map_err(|_| {
                Error::new(
                    ErrorCode::Invalid,
                    ErrorLayer::Request,
                    "named config is missing",
                )
            })?
            .len()
            > u64::try_from(statement::MAX_INPUT).unwrap_or(u64::MAX)
        {
            return Err(Error::new(
                ErrorCode::Oversized,
                ErrorLayer::Request,
                "config exceeds input bound",
            ));
        }
        match config::load_json(path).map_err(|_| {
            Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Request,
                "named JSON config is malformed",
            )
        })? {
            config::Loaded::Present(value) => value,
            config::Loaded::Absent => {
                return Err(Error::new(
                    ErrorCode::Invalid,
                    ErrorLayer::Request,
                    "named config is missing",
                ))
            }
        }
    } else {
        FileConfig::default()
    };
    let default_home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|p| p.join(".signet"))
        .unwrap_or_else(|| PathBuf::from(".signet"));
    let home = config::resolve(
        cli.home.clone(),
        std::env::var_os("SIGNET_HOME").map(|v| ("SIGNET_HOME", PathBuf::from(v))),
        file.home,
        default_home,
    )
    .value;
    let tool = config::resolve(
        cli.keygen.clone(),
        std::env::var_os("SIGNET_KEYGEN").map(|v| ("SIGNET_KEYGEN", PathBuf::from(v))),
        file.keygen,
        PathBuf::from(if cfg!(windows) {
            "C:/Windows/System32/OpenSSH/ssh-keygen.exe"
        } else {
            "/usr/bin/ssh-keygen"
        }),
    )
    .value;
    let verifier = PolicySources {
        flag: cli.verifier_policy.clone(),
        environment: std::env::var_os("SIGNET_VERIFIER_POLICY").map(PathBuf::from),
        config: file.verifier_policy,
    };
    Ok(Settings {
        home,
        tool,
        verifier,
    })
}
fn policy(home: &Path, selected: &Option<PathBuf>) -> LocalPolicy {
    LocalPolicy::new(selected.as_deref().unwrap_or(&home.join("policy")))
}
/// Refuse a secret prompt before anything is created when no person is there.
#[implements("FR-006-AC-2", "NFR-001-AC-2")]
fn require_terminal(cli: &Cli) -> Result<()> {
    if cli.json
        || !std::io::stdin().is_terminal()
        || !streams::stdout_is_terminal()
        || !streams::stderr_is_terminal()
    {
        return Err(Error::new(
            ErrorCode::Terminal,
            ErrorLayer::Terminal,
            "secret prompts require a local terminal",
        ));
    }
    Ok(())
}
/// A terminal interrupt reaches the child; this process survives to record it.
struct SurviveInterrupt(signal_hook::SigId);
impl SurviveInterrupt {
    #[implements("FR-006-AC-7")]
    fn hold() -> Result<Self> {
        signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::default())
            .map(Self)
            .map_err(|_| {
                Error::new(
                    ErrorCode::Terminal,
                    ErrorLayer::Terminal,
                    "cannot install the interrupt guard",
                )
            })
    }
}
impl Drop for SurviveInterrupt {
    fn drop(&mut self) {
        signal_hook::low_level::unregister(self.0);
    }
}
fn write_output(path: &Option<PathBuf>, value: &impl Serialize) -> Result<()> {
    if let Some(path) = path {
        session::write_new(
            path,
            &serde_json::to_vec_pretty(value).map_err(Error::json_at(ErrorLayer::Output))?,
            ErrorLayer::Output,
        )?;
    }
    Ok(())
}
/// Sign every remaining step; each passes the whole guard again.
#[implements("FR-006-AC-1", "FR-006-AC-7", "FR-015-AC-8")]
fn sign_all(
    session: &mut Session,
    tool: &OpenSsh,
    policy: &LocalPolicy,
    action: OperatorAction,
) -> Result<Response> {
    loop {
        streams::write_primary_stdout(workflow::signing_text(session)?.as_bytes())
            .map_err(Error::io_at(ErrorLayer::Output))?;
        let attempt = {
            let _survive = SurviveInterrupt::hold()?;
            workflow::sign_step(session, tool, policy, action)?
        };
        if let Some(refusal) = attempt.refusal {
            return Err(refusal);
        }
        if let Some(response) = attempt.response {
            return Ok(response);
        }
        if attempt.next.is_none() {
            return workflow::response(session);
        }
    }
}
/// Enroll every remaining key and publish. A saved attempt is reconciled
/// first; no key is generated twice.
#[implements("FR-006-AC-1", "FR-006-AC-7", "FR-005-AC-16")]
fn enroll_all(session: &mut Session, tool: &OpenSsh, policy: &LocalPolicy) -> Result<Enrollment> {
    if matches!(
        session.stage(),
        Stage::Enroll(
            EnrollStage::AwaitingHuman
                | EnrollStage::ObservedSuccess
                | EnrollStage::ObservedFailure
                | EnrollStage::UnknownInteraction
        )
    ) {
        if let Some(refusal) = workflow::reconcile(session, tool, policy)?.refusal {
            return Err(refusal);
        }
    }
    while matches!(
        session.stage(),
        Stage::Enroll(EnrollStage::NotStarted | EnrollStage::PartiallyEnrolled)
    ) {
        let attempt = {
            let _survive = SurviveInterrupt::hold()?;
            workflow::enroll_step(session, tool, policy, OperatorAction::Unknown)?
        };
        if let Some(refusal) = attempt.refusal {
            return Err(refusal);
        }
    }
    if session.stage() == Stage::Enroll(EnrollStage::Published) {
        if let Some(enrollment) = session.record().enrolling()?.enrollment()? {
            return Ok(enrollment);
        }
    }
    workflow::publish_enrollment(session, tool, policy)
}
/// The keys of a new enrollment, companion first.
#[implements("FR-015-AC-1", "FR-015-AC-2")]
fn plan(
    principal: &str,
    mode: SignerMode,
    class: Option<AuthenticatorClass>,
    companion: bool,
) -> Result<EnrollmentPlan> {
    let mut primary = KeyRequest::primary(mode);
    if let Some(class) = class {
        primary.declared_class = class;
    }
    let companion = companion.then(|| KeyRequest {
        role: KeyRole::Companion,
        ..KeyRequest::primary(SignerMode::Software)
    });
    EnrollmentPlan::admit(principal, companion.into_iter().chain([primary]))
}
#[implements("FR-006-AC-1", "FR-006-AC-5")]
fn execute_command(cli: &Cli, settings: &Settings) -> Result<(Output, Outcome)> {
    let tool = OpenSsh::new(&settings.tool)?;
    let root = settings.home.join("sessions");
    let Some(command) = &cli.command else {
        return Err(Error::new(
            ErrorCode::Invalid,
            ErrorLayer::Request,
            "choose a command or use a local interactive terminal",
        ));
    };
    match command {
        Commands::Setup => Ok((Output::Setup(workflow::setup(&tool)?), Outcome::Ok)),
        Commands::Enroll(arguments) => enroll(cli, settings, &tool, arguments),
        Commands::Request {
            statement: path,
            profile,
            output,
        } => {
            let statement = Statement::decode(&session::read_bounded(path, ErrorLayer::Request)?)?;
            let request = workflow::create_request(statement, *profile, output)?;
            Ok((Output::Request(request), Outcome::Ok))
        }
        Commands::Sign {
            session: id,
            request: path,
            policy: selected,
            reported_action,
            output,
        } => {
            require_terminal(cli)?;
            let policy = policy(&settings.home, selected);
            let mut session = match (id, path) {
                (Some(id), _) => Session::open(&root, *id)?,
                (None, Some(path)) => {
                    let request =
                        Request::decode(&session::read_bounded(path, ErrorLayer::Request)?)?;
                    workflow::import_request(&root, &tool, &policy, request)?
                }
                (None, None) => {
                    return Err(Error::new(
                        ErrorCode::Invalid,
                        ErrorLayer::Request,
                        "provide session or request",
                    ))
                }
            };
            let response = sign_all(&mut session, &tool, &policy, *reported_action)?;
            write_output(output, &response)?;
            Ok((Output::Response(response), Outcome::Ok))
        }
        Commands::Retry { session: id } => {
            let mut session = Session::open(&root, *id)?;
            workflow::retry(&mut session)?;
            Ok((
                Output::Session(SessionSummary::of(session.record())),
                Outcome::Ok,
            ))
        }
        Commands::Archive { session: id } => Ok((
            Output::Archived(workflow::archive(&root, *id)?),
            Outcome::Ok,
        )),
        Commands::Verify {
            response: path,
            audience,
            policy: selected,
        } => {
            let response = Response::decode(&session::read_bounded(path, ErrorLayer::Request)?)?;
            let verifier = settings.verifier.select()?;
            let receiver = policy(&settings.home, selected).receiver()?;
            let replay = ReplayStore::new(&settings.home.join("replay"))?;
            let verdict = acceptance::accept(
                &response,
                &receiver,
                &verifier,
                audience,
                &SystemClock,
                &tool,
                &replay,
            )?;
            let outcome = if verdict.accepted() {
                Outcome::Ok
            } else {
                Outcome::Partial
            };
            Ok((Output::Verification(Box::new(verdict)), outcome))
        }
        Commands::Status { session: id } => {
            let output = match id {
                Some(id) => {
                    Output::Session(SessionSummary::of(SessionView::read(&root, *id)?.record()))
                }
                None => Output::Sessions(workflow::list(&root)?),
            };
            Ok((output, Outcome::Ok))
        }
        Commands::Resume {
            session: id,
            policy: selected,
        } => {
            let mut session = Session::open(&root, *id)?;
            let reconciled =
                workflow::reconcile(&mut session, &tool, &policy(&settings.home, selected))?;
            let unfinished = matches!(
                session.stage(),
                Stage::Sign(SignStage::UnknownInteraction | SignStage::ObservedFailure)
                    | Stage::Enroll(EnrollStage::UnknownInteraction | EnrollStage::ObservedFailure)
            );
            let outcome = if unfinished || reconciled.refusal.is_some() {
                Outcome::Partial
            } else {
                Outcome::Ok
            };
            Ok((Output::Reconciled(Box::new(reconciled)), outcome))
        }
        Commands::Evidence {
            command:
                EvidenceCommand::Export {
                    session: id,
                    policy: selected,
                    output,
                },
        } => {
            let session = SessionView::read(&root, *id)?;
            let evidence = workflow::export(
                &session,
                &tool,
                &policy(&settings.home, selected),
                &settings.verifier.select()?,
            )?;
            write_output(output, &evidence)?;
            Ok((Output::Evidence(Box::new(evidence)), Outcome::Ok))
        }
    }
}
/// Enroll a new plan, or continue a saved enrollment.
#[implements("FR-005-AC-17", "FR-006-AC-1", "FR-005-AC-13")]
fn enroll(
    cli: &Cli,
    settings: &Settings,
    tool: &OpenSsh,
    arguments: &EnrollArguments,
) -> Result<(Output, Outcome)> {
    let root = settings.home.join("sessions");
    // JSON mode never prompts.
    if cli.json {
        require_terminal(cli)?;
    }
    let policy = policy(&settings.home, &arguments.policy);
    let mut session = if let Some(id) = arguments.session {
        Session::open(&root, id)?
    } else {
        let principal = arguments.principal.as_deref().ok_or_else(|| {
            Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Request,
                "enrollment principal missing",
            )
        })?;
        let plan = plan(
            principal,
            arguments.mode,
            arguments.class,
            arguments.companion,
        )?;
        for line in plan.statement() {
            eprintln!("{line}");
        }
        let native = match (
            &arguments.handle,
            &arguments.public_key,
            &arguments.identity,
            &arguments.fingerprint,
        ) {
            (Some(handle), Some(public_key), Some(identity), Some(fingerprint)) => {
                Some(NativeImport {
                    handle,
                    public_key,
                    identity_reference: identity,
                    expected_fingerprint: fingerprint,
                })
            }
            (None, None, None, None) => None,
            _ => {
                return Err(Error::new(
                    ErrorCode::Invalid,
                    ErrorLayer::Request,
                    "native import requires all exact identity fields",
                ))
            }
        };
        workflow::begin_enrollment(&root, tool, &plan, &policy, native.as_ref())?
    };
    let enrolled = enroll_all(&mut session, tool, &policy)?;
    Ok((
        Output::Enrollment(EnrollmentResult {
            session_id: session.record().session_id,
            fingerprint: enrolled.primary().public.fingerprint.clone(),
            principal: enrolled.principal().to_owned(),
            declared_class: enrolled.primary().public.declared_class,
        }),
        Outcome::Ok,
    ))
}
#[implements("FR-006-AC-1", "FR-006-AC-2", "FR-006-AC-4")]
fn main() -> std::process::ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let outcome = if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                let _ = streams::write_primary_stdout(error.to_string().as_bytes());
                Outcome::Ok
            } else {
                Record::error("invalid", "invalid command arguments; run signet --help").emit(
                    Diagnostics::resolved(
                        if std::env::args_os().any(|arg| arg == "--json") {
                            DiagnosticsFormat::Json
                        } else {
                            DiagnosticsFormat::Human
                        },
                        ColorChoice::Never,
                    ),
                );
                Outcome::Invalid
            };
            return outcome.code().into();
        }
    };
    let diagnostics = Diagnostics::resolved(
        if cli.json {
            DiagnosticsFormat::Json
        } else {
            DiagnosticsFormat::Human
        },
        ColorChoice::Never,
    );
    let result = settings(&cli).and_then(|settings| {
        if cli.command.is_none() {
            if cli.json {
                return Err(Error::new(
                    ErrorCode::Invalid,
                    ErrorLayer::Request,
                    "JSON mode requires a command",
                ));
            }
            if !cli.json
                && !cli.plain
                && std::io::stdin().is_terminal()
                && streams::stdout_is_terminal()
                && streams::stderr_is_terminal()
                && std::env::var("TERM").is_ok_and(|v| v != "dumb")
            {
                ix_signet::tui::run(
                    &settings.home,
                    &OpenSsh::new(&settings.tool)?,
                    &settings.verifier,
                )?;
                return Ok(Outcome::Ok);
            }
            let mut help = Vec::new();
            let storage = Error::io_at(ErrorLayer::Output);
            Cli::command().write_help(&mut help).map_err(&storage)?;
            streams::write_primary_stdout(&help).map_err(&storage)?;
            return Ok(Outcome::Ok);
        }
        let (output, outcome) = execute_command(&cli, &settings)?;
        let text = ix_cli_kit::json::encode(&output, !cli.json).map_err(|_| {
            Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Output,
                "result encoding failed",
            )
        })?;
        streams::write_primary_stdout(format!("{text}\n").as_bytes())
            .map_err(Error::io_at(ErrorLayer::Output))?;
        Ok(outcome)
    });
    match result {
        Ok(outcome) => outcome.code().into(),
        Err(error) => {
            Record::error(error.code.as_str(), &error.message).emit(diagnostics);
            error.code.outcome().code().into()
        }
    }
}

#[cfg(test)]
mod tests {
    use ix_trace_rs::trace;

    use super::*;

    #[test]
    #[trace("FR-015-AC-2")]
    fn enrollment_without_a_choice_selects_the_software_key() {
        let cli = Cli::try_parse_from(["signet", "enroll", "--principal", "operator"]).unwrap();
        let Some(Commands::Enroll(arguments)) = cli.command else {
            panic!("not the enroll command");
        };
        assert_eq!(arguments.mode, SignerMode::Software);
        assert_eq!(arguments.class, None);
        assert!(!arguments.companion);
    }
}
