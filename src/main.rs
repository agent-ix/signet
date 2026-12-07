// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Signet command line and interactive terminal entry point.
#![forbid(unsafe_code)]
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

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
    keys::SignerMode,
    openssh::{OpenSsh, PromptMode},
    replay::ReplayStore,
    session::{self, OperatorAction, Session, SessionRecord},
    statement::{self, Profile, Request, Response, Statement},
    workflow::{self, EvidenceExport, SetupReport},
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
    /// Generate one signer, or import an exact existing native identity.
    Enroll {
        #[arg(long, value_enum, default_value = "software")]
        mode: SignerMode,
        #[arg(long, required_unless_present = "session")]
        principal: Option<String>,
        /// Reconcile/publish an existing enrollment without recreating a key.
        #[arg(long, conflicts_with = "principal")]
        session: Option<Uuid>,
        /// Fresh policy directory; defaults to the selected home/policy.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Explicit unencrypted software fixture generation, no device prompts.
        #[arg(long)]
        batch_fixture: bool,
        #[arg(long, requires_all = ["public_key", "identity", "fingerprint"])]
        handle: Option<PathBuf>,
        #[arg(long)]
        public_key: Option<PathBuf>,
        #[arg(long)]
        identity: Option<String>,
        #[arg(long)]
        fingerprint: Option<String>,
    },
    /// Build an immutable request from a strict statement JSON file.
    Request {
        #[arg(long)]
        statement: PathBuf,
        #[arg(long, value_enum, default_value = "full-v2")]
        profile: Profile,
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Write the bare Request to a fresh file for transport.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Sign one pending session, or import a strict file-routed Request once.
    Sign {
        #[arg(long, conflicts_with = "request", required_unless_present = "request")]
        session: Option<Uuid>,
        #[arg(long, conflicts_with = "session")]
        request: Option<PathBuf>,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        batch_fixture: bool,
        #[arg(long, value_enum, default_value = "unknown")]
        reported_action: OperatorAction,
        #[arg(long)]
        output: Option<PathBuf>,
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
struct SessionSummary {
    version: u32,
    session_id: Uuid,
    operation_id: Uuid,
    kind: session::OperationKind,
    stage: session::Stage,
    fingerprint: Option<String>,
    operator_action: OperatorAction,
    next_action: String,
}
impl From<&SessionRecord> for SessionSummary {
    fn from(record: &SessionRecord) -> Self {
        Self {
            version: record.version,
            session_id: record.session_id,
            operation_id: record.operation_id,
            kind: record.kind,
            stage: record.stage,
            fingerprint: record
                .enrollment
                .as_ref()
                .map(|e| e.primary().public.fingerprint.clone()),
            operator_action: record.operator_action,
            next_action: record.pending_action.clone(),
        }
    }
}
#[derive(Serialize)]
struct RequestResult {
    session_id: Uuid,
    request: Request,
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
    Request(RequestResult),
    Response(Response),
    Verification(Box<AcceptanceVerdict>),
    Session(SessionSummary),
    Sessions(Vec<SessionSummary>),
    Evidence(EvidenceExport),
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
#[implements("FR-006-AC-1", "FR-006-AC-2")]
fn prompt(cli: &Cli, batch: bool) -> Result<PromptMode> {
    if batch {
        return Ok(PromptMode::BatchFixture);
    }
    if cli.json
        || !std::io::stdin().is_terminal()
        || !streams::stdout_is_terminal()
        || !streams::stderr_is_terminal()
    {
        return Err(Error::new(ErrorCode::Unqualified, ErrorLayer::Terminal, "human signing requires a local terminal; --batch-fixture is only for unencrypted software fixtures"));
    }
    Ok(PromptMode::LocalTerminal)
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
        Commands::Enroll {
            mode,
            principal,
            session: enrollment_session,
            policy: selected,
            batch_fixture,
            handle,
            public_key,
            identity,
            fingerprint,
        } => {
            let policy = policy(&settings.home, selected);
            let mut session = if let Some(id) = enrollment_session {
                Session::open(&root, *id)?
            } else {
                let principal = principal.as_deref().ok_or_else(|| {
                    Error::new(
                        ErrorCode::Invalid,
                        ErrorLayer::Request,
                        "enrollment principal missing",
                    )
                })?;
                let plan = EnrollmentPlan::admit(principal, [KeyRequest::primary(*mode)])?;
                workflow::begin_enrollment(&root, &tool, &plan)?
            };
            let native = match (handle, public_key, identity, fingerprint) {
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
            if enrollment_session.is_some() {
                workflow::resume(&mut session, &tool, &policy)?;
            } else {
                workflow::run_enrollment(
                    &mut session,
                    &tool,
                    prompt(cli, *batch_fixture)?,
                    native,
                )?;
            }
            let enrolled: Enrollment = workflow::publish_enrollment(&mut session, &tool, &policy)?;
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
        Commands::Request {
            statement: path,
            profile,
            policy: selected,
            output,
        } => {
            let statement = Statement::decode(&session::read_bounded(path, ErrorLayer::Request)?)?;
            let session = workflow::begin_request(
                &root,
                &tool,
                &policy(&settings.home, selected),
                statement,
                *profile,
            )?;
            let request = session.record().request.clone().ok_or_else(|| {
                Error::new(
                    ErrorCode::Invalid,
                    ErrorLayer::Session,
                    "request checkpoint missing",
                )
            })?;
            write_output(output, &request)?;
            Ok((
                Output::Request(RequestResult {
                    session_id: session.record().session_id,
                    request,
                }),
                Outcome::Ok,
            ))
        }
        Commands::Sign {
            session: id,
            request: path,
            policy: selected,
            batch_fixture,
            reported_action,
            output,
        } => {
            let prompt = prompt(cli, *batch_fixture)?;
            let policy = policy(&settings.home, selected);
            let mut session = if let Some(id) = id {
                Session::open(&root, *id)?
            } else {
                let path = path.as_ref().ok_or_else(|| {
                    Error::new(
                        ErrorCode::Invalid,
                        ErrorLayer::Request,
                        "provide session or request",
                    )
                })?;
                let request = Request::decode(&session::read_bounded(path, ErrorLayer::Request)?)?;
                workflow::begin_request(
                    &root,
                    &tool,
                    &policy,
                    request.statement().clone(),
                    request.binding().profile,
                )?
            };
            if prompt == PromptMode::LocalTerminal {
                streams::write_primary_stdout(workflow::signing_text(&session)?.as_bytes())
                    .map_err(Error::io_at(ErrorLayer::Output))?;
            }
            // A signature without the required presence is kept and written like
            // any other, and the step is then reported as refused.
            let signed = workflow::sign(&mut session, &tool, &policy, prompt, *reported_action);
            let refused = match signed {
                Ok(()) => None,
                Err(error) if error.code == ErrorCode::Presence => Some(error),
                Err(error) => return Err(error),
            };
            let response = workflow::response(&session)?;
            write_output(output, &response)?;
            if let Some(refused) = refused {
                return Err(refused);
            }
            let outcome = if session.record().stage == session::Stage::Verified {
                Outcome::Ok
            } else {
                Outcome::Partial
            };
            Ok((Output::Response(response), outcome))
        }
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
            if let Some(id) = id {
                let session = Session::open(&root, *id)?;
                Ok((
                    Output::Session(SessionSummary::from(session.record())),
                    Outcome::Ok,
                ))
            } else {
                let mut records = Vec::new();
                if root.exists() {
                    let storage = Error::io_at(ErrorLayer::Session);
                    for entry in std::fs::read_dir(&root).map_err(&storage)? {
                        let entry = entry.map_err(&storage)?;
                        if let Some(id) = entry
                            .file_name()
                            .to_str()
                            .and_then(|v| Uuid::parse_str(v).ok())
                        {
                            let session = Session::open(&root, id)?;
                            records.push(SessionSummary::from(session.record()));
                        }
                    }
                }
                records.sort_by_key(|record| record.session_id);
                Ok((Output::Sessions(records), Outcome::Ok))
            }
        }
        Commands::Resume {
            session: id,
            policy: selected,
        } => {
            let mut session = Session::open(&root, *id)?;
            workflow::resume(&mut session, &tool, &policy(&settings.home, selected))?;
            let outcome = if matches!(
                session.record().stage,
                session::Stage::UnknownInteraction | session::Stage::ObservedFailure
            ) {
                Outcome::Partial
            } else {
                Outcome::Ok
            };
            Ok((
                Output::Session(SessionSummary::from(session.record())),
                outcome,
            ))
        }
        Commands::Evidence {
            command:
                EvidenceCommand::Export {
                    session: id,
                    policy: selected,
                    output,
                },
        } => {
            let mut session = Session::open(&root, *id)?;
            let evidence = workflow::export(
                &mut session,
                &tool,
                &policy(&settings.home, selected),
                &settings.verifier.select()?,
            )?;
            write_output(output, &evidence)?;
            Ok((Output::Evidence(evidence), Outcome::Ok))
        }
    }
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
