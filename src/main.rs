// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Signet command line and interactive terminal entry point. A driver of the
//! core: it parses, calls and prints, and decides no admission.
#![forbid(unsafe_code)]
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use clap::{CommandFactory, Parser, Subcommand};
use ix_cli_kit::{
    config,
    exit::Outcome,
    streams::{self, ColorChoice, Diagnostics, DiagnosticsFormat, Record},
};
use ix_signet::interrupt::SurviveInterrupt;
use ix_signet::{
    acceptance::{AcceptanceVerdict, PolicySources},
    enrollment::{Enrollment, EnrollmentRoute, PublicEnrollment},
    identity::{LocalPolicy, NativeImport},
    keys::{KeyType, SignerMode},
    openssh::{AuthenticatorClass, OpenSsh},
    session::{self, OperatorAction, Session, SessionView},
    statement::{self, Profile, Request, Response, Statement},
    workflow::{
        self, ArchivedSession, AttemptReport, EvidenceExport, Expectation, FreshOutput, NextStep,
        Prompts, Receipt, Receiving, Reconciled, Refusal, SessionEntry, SessionSummary,
        SetupReport, TrustPreview,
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
    /// Use this JSON file instead of ~/.ix/signet/config.json.
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// Selected ssh-keygen (flag > SIGNET_KEYGEN > config > /usr/bin/ssh-keygen).
    #[arg(long, global = true)]
    keygen: Option<PathBuf>,
    /// Verifier policy file (flag > SIGNET_VERIFIER_POLICY > config > built in).
    #[arg(long, global = true)]
    verifier_policy: Option<PathBuf>,
    /// Policy directory of the signer or verifier; the selected home/policy when
    /// absent.
    #[arg(long, global = true)]
    policy: Option<PathBuf>,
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
        #[arg(long)]
        request: Option<PathBuf>,
        #[arg(long, value_enum, default_value = "unknown")]
        reported_action: OperatorAction,
        /// Also write the Response to a fresh file.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Write the Response of a verified session again, without signing.
    Response {
        #[arg(long)]
        session: Uuid,
        #[arg(long)]
        output: PathBuf,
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
    },
    /// Grade a response again under today's rule; accepts and consumes nothing.
    Reevaluate {
        #[arg(long)]
        response: PathBuf,
        #[arg(long)]
        audience: String,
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
    },
    /// Export the fixed public evidence schema after reverification.
    Evidence {
        #[command(subcommand)]
        command: EvidenceCommand,
    },
    /// Hand a public enrollment to a receiver, or confirm one as the receiver.
    Trust {
        #[command(subcommand)]
        command: TrustCommand,
    },
}
#[derive(clap::Args)]
struct EnrollArguments {
    #[arg(long, value_enum, default_value = "software")]
    mode: SignerMode,
    /// Declared authenticator class; the mode's own class when absent.
    #[arg(long, value_enum)]
    class: Option<AuthenticatorClass>,
    /// Key type of the primary; the mode's default when absent.
    #[arg(long, value_enum)]
    key_type: Option<KeyType>,
    /// Add a passphrase-protected post-quantum companion key.
    #[arg(long)]
    companion: bool,
    #[arg(long, required_unless_present = "session")]
    principal: Option<String>,
    /// Continue a saved enrollment without recreating a key.
    #[arg(long, conflicts_with = "principal")]
    session: Option<Uuid>,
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
        output: Option<PathBuf>,
    },
}
#[derive(Subcommand)]
enum TrustCommand {
    /// Write this signer's public enrollment, with no local path, to a fresh file.
    Export {
        #[arg(long)]
        output: PathBuf,
    },
    /// Show what a public enrollment would trust; with --confirm and the shown
    /// digest, make the verifier policy. Obtain the expected values apart from
    /// the file.
    Import {
        #[arg(long)]
        file: PathBuf,
        /// Expected fingerprint of the primary key.
        #[arg(long)]
        fingerprint: String,
        /// Expected signer mode of the primary key.
        #[arg(long, value_enum)]
        mode: SignerMode,
        /// Expected declared class of the primary key.
        #[arg(long, value_enum)]
        class: AuthenticatorClass,
        /// Expected fingerprint of the companion key, when there is one.
        #[arg(long)]
        companion_fingerprint: Option<String>,
        /// Write the verifier policy from the previewed file, named by the
        /// digest the preview showed.
        #[arg(long, value_name = "DIGEST")]
        confirm: Option<String>,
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
    keygen: PathBuf,
    policy: PathBuf,
    verifier: PolicySources,
}
impl Settings {
    fn sessions(&self) -> PathBuf {
        workflow::session_root(&self.home, &self.policy)
    }
    fn policy(&self) -> LocalPolicy {
        LocalPolicy::new(&self.policy)
    }
    /// Built only by a command that runs it.
    fn tool(&self) -> Result<OpenSsh> {
        OpenSsh::new(&self.keygen)
    }
}
#[derive(Serialize)]
struct EnrollmentResult {
    session_id: Uuid,
    fingerprint: String,
    principal: String,
    declared_class: AuthenticatorClass,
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
    PublicEnrollment(Box<PublicEnrollment>),
    Trust(TrustPreview),
}
/// A command's complete payload, with why it falls short when it does.
struct Done {
    output: Output,
    shortfall: Option<Refusal>,
}
impl From<Output> for Done {
    fn from(output: Output) -> Self {
        Self {
            output,
            shortfall: None,
        }
    }
}
/// A refusal, with the attempt it followed when one ran.
struct Failure {
    error: Error,
    attempt: Option<Box<AttemptReport>>,
}
impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self {
            error,
            attempt: None,
        }
    }
}
/// One refusal on stderr, the kit's record with the code and failing layer.
#[derive(Serialize)]
struct Diagnostic<'a> {
    #[serde(flatten)]
    record: Record<'a>,
    code: &'a str,
    layer: &'a str,
    #[serde(flatten)]
    attempt: Option<AttemptReport>,
}
#[implements("FR-006-AC-10", "FR-006-AC-2")]
fn diagnose(
    format: DiagnosticsFormat,
    code: &str,
    layer: &str,
    message: &str,
    attempt: Option<AttemptReport>,
) {
    let mut human = format!("{code}/{layer}: {message}");
    if let Some(attempt) = &attempt {
        human.push_str(&format!(
            "\nsession {}: {}",
            attempt.session_id, attempt.next_action
        ));
    }
    let diagnostic = Diagnostic {
        record: Record::error(code, message),
        code,
        layer,
        attempt,
    };
    match format {
        DiagnosticsFormat::Json => match ix_cli_kit::json::encode(&diagnostic, false) {
            Ok(text) => eprintln!("{text}"),
            Err(_) => eprintln!("{human}"),
        },
        DiagnosticsFormat::Human => eprintln!("{human}"),
    }
}
/// The refusal of the command line's own arguments or configuration.
fn invalid(message: &'static str) -> Error {
    Error::new(ErrorCode::Invalid, ErrorLayer::Request, message)
}
fn oversized(message: &'static str) -> Error {
    Error::new(ErrorCode::Oversized, ErrorLayer::Request, message)
}
fn unencodable(message: &'static str) -> Error {
    Error::new(ErrorCode::Invalid, ErrorLayer::Output, message)
}
#[implements("FR-006-AC-3", "FR-018-AC-18")]
fn user_home() -> Option<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    config::xdg::honour_override(std::env::var_os(var).as_deref())
}

/// Only discover settings in an absolute user home, never the current directory.
#[implements("FR-006-AC-3", "FR-007-AC-12")]
fn file_config(named: Option<&Path>) -> Result<FileConfig> {
    let default;
    let path = if let Some(path) = named {
        path
    } else {
        let Some(home) = user_home() else {
            return Ok(FileConfig::default());
        };
        default = home.join(".ix/signet/config.json");
        if !default
            .try_exists()
            .map_err(|_| invalid("cannot inspect ~/.ix/signet/config.json"))?
        {
            return Ok(FileConfig::default());
        }
        &default
    };
    let missing = || invalid("named config is missing");
    let metadata = std::fs::metadata(path).map_err(|_| missing())?;
    if !metadata.is_file() {
        return Err(invalid("config must be a regular JSON file"));
    }
    if metadata.len() > u64::try_from(statement::MAX_INPUT).unwrap_or(u64::MAX) {
        return Err(oversized("config exceeds input bound"));
    }
    let file: FileConfig = match config::load_json(path)
        .map_err(|_| invalid("invalid JSON config (default ~/.ix/signet/config.json)"))?
    {
        config::Loaded::Present(value) => value,
        config::Loaded::Absent => return Err(missing()),
    };
    if named.is_none()
        && [&file.home, &file.keygen, &file.verifier_policy]
            .into_iter()
            .flatten()
            .any(|p| !p.is_absolute())
    {
        return Err(invalid("use absolute paths in ~/.ix/signet/config.json"));
    }
    Ok(file)
}

#[implements("FR-006-AC-3", "FR-018-AC-18")]
fn state_home(
    flag: Option<PathBuf>,
    environment: Option<PathBuf>,
    file: Option<PathBuf>,
    profile: Option<PathBuf>,
    windows: bool,
) -> Result<PathBuf> {
    let default_home = profile
        .filter(|p| p.is_absolute())
        .map(|p| p.join(".signet"))
        .or_else(|| (!windows).then(|| PathBuf::from(".signet")));
    let home = config::resolve(
        flag,
        environment.map(|p| ("SIGNET_HOME", p)),
        file,
        default_home.unwrap_or_default(),
    )
    .value;
    if home.as_os_str().is_empty() {
        return Err(invalid("Set --home or SIGNET_HOME for local state"));
    }
    Ok(home)
}

#[implements("FR-006-AC-3", "FR-006-AC-11", "FR-007-AC-12", "FR-018-AC-18")]
fn settings(cli: &Cli) -> Result<Settings> {
    let file = file_config(cli.config.as_deref())?;
    let home = state_home(
        cli.home.clone(),
        std::env::var_os("SIGNET_HOME").map(PathBuf::from),
        file.home,
        user_home(),
        cfg!(windows),
    )?;
    let keygen = config::resolve(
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
    let policy = cli.policy.clone().unwrap_or_else(|| home.join("policy"));
    Ok(Settings {
        home,
        keygen,
        policy,
        verifier,
    })
}
/// JSON output is read by a program, which is never prompted.
const fn prompts(cli: &Cli) -> Prompts {
    if cli.json {
        Prompts::Automation
    } else {
        Prompts::Interactive
    }
}
fn read_request_file(path: &Path) -> Result<Vec<u8>> {
    session::read_bounded(path, ErrorLayer::Request)
}
/// Sign every remaining step; each passes the whole guard again.
#[implements("FR-006-AC-1", "FR-006-AC-7", "FR-015-AC-8")]
fn sign_all(
    session: &mut Session,
    tool: &OpenSsh,
    policy: &LocalPolicy,
    action: OperatorAction,
) -> std::result::Result<Response, Failure> {
    loop {
        streams::write_primary_stdout(workflow::signing_text(session)?.as_bytes())
            .map_err(Error::io_at(ErrorLayer::Output))?;
        let mut attempt = {
            let _survive = SurviveInterrupt::hold()?;
            workflow::sign_step(session, tool, policy, action)?
        };
        let report = attempt.report();
        if let Some(error) = attempt.refusal.take() {
            return Err(Failure {
                error,
                attempt: Some(Box::new(report)),
            });
        }
        if let Some(response) = attempt.response {
            return Ok(response);
        }
        if attempt.next.is_none() {
            return Ok(workflow::response(session)?);
        }
    }
}
/// Enroll every remaining key and publish. A saved attempt is reconciled
/// first; no key is generated twice.
#[implements("FR-006-AC-1", "FR-006-AC-7", "FR-005-AC-16", "FR-012-AC-2")]
fn enroll_all(
    session: &mut Session,
    tool: &OpenSsh,
    policy: &LocalPolicy,
) -> std::result::Result<Enrollment, Failure> {
    if workflow::next_step(session) == NextStep::Reconcile {
        if let Some(refusal) = workflow::reconcile(session, tool, policy)?.refusal {
            return Err(refusal.into());
        }
    }
    while workflow::next_step(session) == NextStep::Enroll {
        let mut attempt = {
            let _survive = SurviveInterrupt::hold()?;
            workflow::enroll_step(session, tool, policy, OperatorAction::Unknown)?
        };
        let report = attempt.report();
        if let Some(error) = attempt.refusal.take() {
            return Err(Failure {
                error,
                attempt: Some(Box::new(report)),
            });
        }
    }
    match workflow::published_enrollment(session)? {
        Some(enrollment) => Ok(enrollment),
        None => Ok(workflow::publish_enrollment(session, tool, policy)?),
    }
}
#[implements("FR-006-AC-1", "FR-006-AC-5", "FR-006-AC-9", "FR-012-AC-2")]
fn execute_command(
    cli: &Cli,
    command: &Commands,
    settings: &Settings,
) -> std::result::Result<Done, Failure> {
    let root = settings.sessions();
    let policy = settings.policy();
    let done: Done = match command {
        Commands::Setup => Output::Setup(workflow::setup(&settings.tool()?)?).into(),
        Commands::Enroll(arguments) => enroll(cli, settings, arguments)?.into(),
        Commands::Request {
            statement: path,
            profile,
            output,
        } => {
            let statement = Statement::decode(&read_request_file(path)?)?;
            Output::Request(workflow::create_request(statement, *profile, output)?).into()
        }
        Commands::Sign {
            session: id,
            request: path,
            reported_action,
            output,
        } => {
            workflow::admit_prompts(prompts(cli))?;
            let output = output.as_deref().map(FreshOutput::reserve).transpose()?;
            let tool = settings.tool()?;
            let mut session = match id {
                Some(id) => Session::open(&root, *id)?,
                // The parser requires a request when there is no session.
                None => {
                    let path = path.as_deref().unwrap_or(Path::new(""));
                    let request = Request::decode(&read_request_file(path)?)?;
                    workflow::import_for_signing(&root, &tool, &policy, request, prompts(cli))?
                }
            };
            let response = sign_all(&mut session, &tool, &policy, *reported_action)?;
            if let Some(output) = output {
                output.write(&response)?;
            }
            Output::Response(response).into()
        }
        Commands::Response {
            session: id,
            output,
        } => {
            let view = SessionView::read(&root, *id)?;
            let response = workflow::response(&view)?;
            FreshOutput::reserve(output)?.write(&response)?;
            Output::Response(response).into()
        }
        Commands::Retry { session: id } => {
            let mut session = Session::open(&root, *id)?;
            workflow::retry(&mut session)?;
            Output::Session(workflow::summary(&session)).into()
        }
        Commands::Archive { session: id } => {
            Output::Archived(workflow::archive(&root, *id)?).into()
        }
        Commands::Verify {
            response: path,
            audience,
        } => receive(settings, path, audience, Receipt::Accept)?,
        Commands::Reevaluate {
            response: path,
            audience,
        } => receive(settings, path, audience, Receipt::Reevaluate)?,
        Commands::Status { session: id } => match id {
            Some(id) => {
                let view = SessionView::read(&root, *id)?;
                Output::Session(workflow::summary(&view))
            }
            None => Output::Sessions(workflow::list(&root)?),
        }
        .into(),
        Commands::Resume { session: id } => {
            let mut session = Session::open(&root, *id)?;
            let reconciled = workflow::reconcile(&mut session, &settings.tool()?, &policy)?;
            Done {
                shortfall: reconciled.shortfall(),
                output: Output::Reconciled(Box::new(reconciled)),
            }
        }
        Commands::Evidence {
            command:
                EvidenceCommand::Export {
                    session: id,
                    output,
                },
        } => {
            let session = SessionView::read(&root, *id)?;
            let output = output.as_deref().map(FreshOutput::reserve).transpose()?;
            let evidence = workflow::export(
                &session,
                &settings.tool()?,
                &policy,
                &settings.verifier.select()?,
            )?;
            if let Some(output) = output {
                output.write(&evidence)?;
            }
            Output::Evidence(Box::new(evidence)).into()
        }
        Commands::Trust { command } => trust(settings, command)?.into(),
    };
    Ok(done)
}
#[implements("FR-006-AC-1", "FR-006-AC-10", "FR-017-AC-6")]
fn receive(settings: &Settings, path: &Path, audience: &str, receipt: Receipt) -> Result<Done> {
    let response = Response::decode(&read_request_file(path)?)?;
    let verdict = workflow::receive(
        Receiving {
            home: &settings.home,
            policy: &settings.policy(),
            verifier: &settings.verifier,
            audience,
        },
        &settings.tool()?,
        &response,
        receipt,
    )?;
    Ok(Done {
        shortfall: verdict.refusal().as_ref().map(Refusal::from),
        output: Output::Verification(Box::new(verdict)),
    })
}
#[implements("FR-006-AC-1", "FR-014-AC-1", "FR-014-AC-5")]
fn trust(settings: &Settings, command: &TrustCommand) -> Result<Output> {
    let policy = settings.policy();
    match command {
        TrustCommand::Export { output } => Ok(Output::PublicEnrollment(Box::new(
            workflow::export_trust(&policy, output)?,
        ))),
        TrustCommand::Import {
            file,
            fingerprint,
            mode,
            class,
            companion_fingerprint,
            confirm,
        } => {
            let expectation = Expectation {
                fingerprint,
                mode: *mode,
                declared_class: *class,
                companion_fingerprint: companion_fingerprint.as_deref(),
            };
            let tool = settings.tool()?;
            let preview = match confirm {
                Some(previewed) => {
                    workflow::import_trust(&policy, &tool, file, &expectation, previewed)?
                }
                None => workflow::preview_trust(&policy, &tool, file, &expectation)?,
            };
            Ok(Output::Trust(preview))
        }
    }
}
/// Enroll a new plan, or continue a saved enrollment.
#[implements(
    "FR-005-AC-17",
    "FR-006-AC-1",
    "FR-005-AC-13",
    "FR-006-AC-11",
    "FR-018-AC-2"
)]
fn enroll(
    cli: &Cli,
    settings: &Settings,
    arguments: &EnrollArguments,
) -> std::result::Result<Output, Failure> {
    let root = settings.sessions();
    // JSON mode never prompts.
    if cli.json {
        workflow::admit_prompts(Prompts::Automation)?;
    }
    let policy = settings.policy();
    let tool = settings.tool()?;
    let mut session = if let Some(id) = arguments.session {
        Session::open(&root, id)?
    } else {
        let plan = EnrollmentRoute {
            mode: arguments.mode,
            class: arguments.class,
            key_type: arguments.key_type,
            companion: arguments.companion || arguments.mode.platform_key(),
        }
        .plan(arguments.principal.as_deref().unwrap_or_default())?;
        for line in plan.statement() {
            eprintln!("{line}");
        }
        let native = NativeImport::from_fields(
            arguments.handle.as_deref(),
            arguments.public_key.as_deref(),
            arguments.identity.as_deref(),
            arguments.fingerprint.as_deref(),
        )?;
        workflow::begin_enrollment(&root, &tool, &plan, &policy, native.as_ref())?
    };
    let enrolled = enroll_all(&mut session, &tool, &policy)?;
    Ok(Output::Enrollment(EnrollmentResult {
        session_id: workflow::summary(&session).session_id,
        fingerprint: enrolled.primary().public.fingerprint.clone(),
        principal: enrolled.principal().to_owned(),
        declared_class: enrolled.primary().public.declared_class,
    }))
}
#[implements("FR-006-AC-1", "FR-006-AC-2", "FR-006-AC-4", "FR-006-AC-10")]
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
                let refused = invalid("invalid command arguments; run signet --help");
                diagnose(
                    format(std::env::args_os().any(|arg| arg == "--json")),
                    refused.code.as_str(),
                    refused.layer.as_str(),
                    &refused.message,
                    None,
                );
                Outcome::Invalid
            };
            return outcome.code().into();
        }
    };
    let diagnostics = format(cli.json);
    match run(&cli, diagnostics) {
        Ok(outcome) => outcome.code().into(),
        Err(Failure { error, attempt }) => {
            diagnose(
                diagnostics,
                error.code.as_str(),
                error.layer.as_str(),
                &error.message,
                attempt.map(|attempt| *attempt),
            );
            error.code.outcome().code().into()
        }
    }
}
fn format(json: bool) -> DiagnosticsFormat {
    // The kit resolves the colour decision; Signet's diagnostics use none.
    let format = if json {
        DiagnosticsFormat::Json
    } else {
        DiagnosticsFormat::Human
    };
    Diagnostics::resolved(format, ColorChoice::Never).format
}
#[implements("FR-006-AC-1", "FR-006-AC-2", "FR-006-AC-10")]
fn run(cli: &Cli, diagnostics: DiagnosticsFormat) -> std::result::Result<Outcome, Failure> {
    let settings = settings(cli)?;
    let Some(command) = &cli.command else {
        if cli.json {
            return Err(invalid("JSON mode requires a command").into());
        }
        if !cli.plain
            && std::io::stdin().is_terminal()
            && streams::stdout_is_terminal()
            && streams::stderr_is_terminal()
            && std::env::var("TERM").is_ok_and(|v| v != "dumb")
        {
            ix_signet::tui::run(
                &settings.home,
                &settings.keygen,
                &settings.policy,
                &settings.verifier,
            )?;
            return Ok(Outcome::Ok);
        }
        let mut help = Vec::new();
        let storage = Error::io_at(ErrorLayer::Output);
        Cli::command().write_help(&mut help).map_err(&storage)?;
        streams::write_primary_stdout(&help).map_err(&storage)?;
        return Ok(Outcome::Ok);
    };
    let done = execute_command(cli, command, &settings)?;
    let text = ix_cli_kit::json::encode(&done.output, !cli.json)
        .map_err(|_| unencodable("result encoding failed"))?;
    streams::write_primary_stdout(format!("{text}\n").as_bytes())
        .map_err(Error::io_at(ErrorLayer::Output))?;
    match done.shortfall {
        Some(refusal) => {
            diagnose(
                diagnostics,
                refusal.code,
                refusal.layer,
                &refusal.message,
                None,
            );
            Ok(Outcome::Partial)
        }
        None => Ok(Outcome::Ok),
    }
}

#[cfg(test)]
mod tests {
    use ix_trace_rs::trace;

    use super::*;

    #[test]
    #[trace("FR-006-AC-3", "FR-018-AC-18")]
    fn windows_state_requires_a_profile_or_explicit_home() {
        for profile in [None, Some(PathBuf::new()), Some("relative".into())] {
            assert_eq!(
                state_home(None, None, None, profile, true)
                    .unwrap_err()
                    .code,
                ErrorCode::Invalid
            );
        }
        let profile = std::env::current_dir().unwrap();
        assert_eq!(
            state_home(None, None, None, Some(profile.clone()), true).unwrap(),
            profile.join(".signet")
        );
        for (flag, env, file, expected) in [
            (Some("flag"), Some("env"), Some("file"), "flag"),
            (None, Some("env"), Some("file"), "env"),
            (None, None, Some("file"), "file"),
        ] {
            let home = state_home(
                flag.map(PathBuf::from),
                env.map(PathBuf::from),
                file.map(PathBuf::from),
                None,
                true,
            )
            .unwrap();
            assert_eq!(home, Path::new(expected));
        }
        assert!(state_home(None, Some(PathBuf::new()), None, None, true).is_err());
        assert_eq!(
            state_home(None, None, None, None, false).unwrap(),
            Path::new(".signet")
        );
    }

    #[test]
    #[trace("FR-015-AC-2")]
    fn enrollment_without_a_choice_selects_the_software_key() {
        let cli = Cli::try_parse_from(["signet", "enroll", "--principal", "operator"]).unwrap();
        let Some(Commands::Enroll(arguments)) = cli.command else {
            panic!("not the enroll command");
        };
        assert_eq!(arguments.mode, SignerMode::Software);
        assert_eq!(arguments.class, None);
        assert_eq!(arguments.key_type, None);
        assert!(!arguments.companion);
    }
}
