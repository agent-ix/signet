// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
use futures_util::{SinkExt, StreamExt};
use ix_signet::{
    identity::IdentityPolicy,
    keys::SignerMode,
    openssh::OpenSsh,
    session::{OperatorAction, Session},
    workflow::{self, CompletionEvidence, SignSelection},
    Error, ErrorCode, ErrorLayer, Result,
};
use ix_trace_rs::implements;
use signature::Signer;
use ssh_agent_lib::proto::{Identity, PublicCredential, Request, Response, SignRequest};
use ssh_encoding::{Decode, Encode, Reader};
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, SshSig};
use std::{
    path::Path,
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    net::UnixListener,
    process::Command,
    sync::{mpsc, oneshot},
};
use tokio_util::{codec::LengthDelimitedCodec, sync::CancellationToken};

const FRAME_LIMIT: usize = 16 * 1024;
const OUTPUT_LIMIT: usize = 64 * 1024;

fn failure(code: ErrorCode, layer: ErrorLayer) -> Error {
    Error::new(
        code,
        layer,
        "software agent qualification refused or interrupted",
    )
}

#[implements("FR-011-AC-5")]
fn check_phase(cancel: &CancellationToken, end: Instant) -> Result<()> {
    if cancel.is_cancelled() {
        Err(failure(ErrorCode::Cancelled, ErrorLayer::Request))
    } else if Instant::now() >= end {
        Err(failure(ErrorCode::Timeout, ErrorLayer::Tool))
    } else {
        Ok(())
    }
}

#[implements("FR-011-AC-5")]
async fn finish_output<F>(output: F, end: tokio::time::Instant) -> Result<()>
where
    F: std::future::Future<Output = Result<()>>,
{
    if tokio::time::Instant::now() >= end {
        return Err(failure(ErrorCode::Timeout, ErrorLayer::Tool));
    }
    tokio::time::timeout_at(end, output)
        .await
        .map_err(|_| failure(ErrorCode::Timeout, ErrorLayer::Tool))?
}

#[implements("FR-011-AC-5")]
fn teardown_deadline(overall: tokio::time::Instant, budget: Duration) -> tokio::time::Instant {
    overall.min(tokio::time::Instant::now() + budget)
}

/// Fresh in-memory software P256 fixture; never a keychain/native key.
pub struct SoftwareKey {
    key: Arc<PrivateKey>,
    #[cfg(test)]
    gate: Option<PortGate>,
}
#[cfg(test)]
struct PortGate {
    started: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}
impl SoftwareKey {
    /// Generate a software-only fixture. Secret material is never exported.
    #[implements("FR-011-AC-6")]
    pub fn generate() -> Result<Self> {
        PrivateKey::random(
            &mut rand_core::OsRng,
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
        )
        .map(|key| Self {
            key: Arc::new(key),
            #[cfg(test)]
            gate: None,
        })
        .map_err(|_| failure(ErrorCode::Unavailable, ErrorLayer::Tool))
    }
    /// Public record for explicitly declared Software enrollment.
    #[implements("FR-011-AC-6")]
    pub fn public_key(&self) -> Result<String> {
        self.key
            .public_key()
            .to_openssh()
            .map_err(|_| failure(ErrorCode::Identity, ErrorLayer::Identity))
    }
}

/// Monotonic operation budgets. Zero durations deliberately expire immediately.
#[derive(Clone, Debug)]
pub struct Limits {
    /// Whole operation including preparation and verification.
    pub overall: Duration,
    /// Synchronous common preflight, clamped OpenSSH commands.
    pub preparation: Duration,
    /// Socket admission and each read/write before the single grant.
    pub waiting: Duration,
    /// Signing-port reply.
    pub reply: Duration,
    /// Common signature reconciliation.
    pub verification: Duration,
    /// Endpoint/child/task teardown.
    pub teardown: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            overall: Duration::from_secs(180),
            preparation: Duration::from_secs(15),
            waiting: Duration::from_secs(15),
            reply: Duration::from_secs(120),
            verification: Duration::from_secs(15),
            teardown: Duration::from_secs(5),
        }
    }
}
impl Limits {
    #[implements("FR-011-AC-5")]
    fn validate(&self) -> Result<()> {
        let max = Self::default();
        if self.overall > max.overall
            || self.preparation > max.preparation
            || self.waiting > max.waiting
            || self.reply > max.reply
            || self.verification > max.verification
            || self.teardown > max.teardown
        {
            return Err(failure(ErrorCode::Invalid, ErrorLayer::Request));
        }
        Ok(())
    }
}
/// Software transport observations; these do not assert hardware or display trust.
#[derive(Debug, Default)]
pub struct Qualification {
    /// Number of durable grants actually issued.
    pub tickets: usize,
    /// Number of software private-key calls.
    pub callbacks: usize,
    /// Connections accepted, including failed requests.
    pub connections: usize,
    /// Frame bodies received, including rejected messages.
    pub frames: usize,
}

struct Approved {
    identity: Vec<u8>,
    sign: Vec<u8>,
    credential: PublicCredential,
    data: Vec<u8>,
}
#[implements("FR-011-AC-3", "FR-011-AC-4")]
fn encode(value: &impl Encode) -> Result<Vec<u8>> {
    let len = value
        .encoded_len()
        .map_err(|_| failure(ErrorCode::Invalid, ErrorLayer::Request))?;
    if len > FRAME_LIMIT {
        return Err(failure(ErrorCode::Oversized, ErrorLayer::Request));
    }
    let mut bytes = Vec::with_capacity(len);
    value
        .encode(&mut bytes)
        .map_err(|_| failure(ErrorCode::Invalid, ErrorLayer::Request))?;
    Ok(bytes)
}
impl Approved {
    #[implements("FR-011-AC-3", "FR-011-AC-4", "FR-011-AC-6")]
    fn new(selection: &SignSelection, key: &SoftwareKey) -> Result<Self> {
        if selection.mode() != SignerMode::Software {
            return Err(failure(ErrorCode::Unqualified, ErrorLayer::Provider));
        }
        let public = ssh_key::PublicKey::from_openssh(
            std::str::from_utf8(selection.public_key())
                .map_err(|_| failure(ErrorCode::Identity, ErrorLayer::Identity))?,
        )
        .map_err(|_| failure(ErrorCode::Identity, ErrorLayer::Identity))?;
        if public.key_data() != key.key.public_key().key_data()
            || public.fingerprint(HashAlg::Sha256).to_string() != selection.fingerprint()
        {
            return Err(failure(ErrorCode::Identity, ErrorLayer::Identity));
        }
        let credential = PublicCredential::Key(public.key_data().clone());
        let data = SshSig::signed_data(
            selection.namespace(),
            HashAlg::Sha512,
            selection.signing_bytes(),
        )
        .map_err(|_| failure(ErrorCode::Invalid, ErrorLayer::Request))?;
        let sign = encode(&Request::SignRequest(SignRequest {
            credential: credential.clone(),
            data: data.clone(),
            flags: 0,
        }))?;
        Ok(Self {
            identity: encode(&Request::RequestIdentities)?,
            sign,
            credential,
            data,
        })
    }
    #[implements("FR-011-AC-3", "FR-011-AC-4")]
    fn decode(&self, frame: &[u8]) -> Result<Request> {
        if frame != self.identity && frame != self.sign {
            return Err(failure(ErrorCode::Invalid, ErrorLayer::Request));
        }
        let mut reader = frame;
        let request = Request::decode(&mut reader)
            .map_err(|_| failure(ErrorCode::Invalid, ErrorLayer::Request))?;
        reader
            .finish(())
            .map_err(|_| failure(ErrorCode::Invalid, ErrorLayer::Request))?;
        match &request {
            Request::RequestIdentities => {}
            Request::SignRequest(sign)
                if sign.credential == self.credential
                    && sign.data == self.data
                    && sign.flags == 0 => {}
            _ => return Err(failure(ErrorCode::Invalid, ErrorLayer::Request)),
        }
        Ok(request)
    }
}

type GrantRequest = oneshot::Sender<()>;
struct RunResult {
    exit: Option<i32>,
    result: Result<Qualification>,
}
struct Deadlines {
    phase: tokio::time::Instant,
    overall: tokio::time::Instant,
}
struct Invocation<'a> {
    socket: &'a Path,
    public: &'a Path,
    payload: &'a Path,
    tool: &'a Path,
    namespace: &'a str,
}
struct RunControl {
    cancel: CancellationToken,
    shutdown: CancellationToken,
}

/// Execute a real stock OpenSSH child through the software qualification agent.
///
/// Call from a synchronous thread, or offload this whole call from an async
/// consumer. The scoped runtime owns sockets/tasks; this thread owns Session.
#[implements("FR-011-AC-1", "FR-011-AC-2", "FR-011-AC-5", "FR-011-AC-6")]
pub fn qualify(
    session: &mut Session,
    tool: &OpenSsh,
    policy: &dyn IdentityPolicy,
    key: SoftwareKey,
    cancel: CancellationToken,
    limits: Limits,
) -> Result<Qualification> {
    limits.validate()?;
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err(failure(ErrorCode::Invalid, ErrorLayer::Request));
    }
    if cancel.is_cancelled() {
        return Err(failure(ErrorCode::Cancelled, ErrorLayer::Request));
    }
    let overall = Instant::now()
        .checked_add(limits.overall)
        .ok_or_else(|| failure(ErrorCode::Invalid, ErrorLayer::Request))?;
    let preparation = overall.min(
        Instant::now()
            .checked_add(limits.preparation)
            .ok_or_else(|| failure(ErrorCode::Invalid, ErrorLayer::Request))?,
    );
    let prepared_tool = tool.clone().with_deadline(preparation);
    let selection = workflow::prepare_sign(session, &prepared_tool, policy)?;
    let approved = Approved::new(&selection, &key)?;
    // No reply is due after the request window ends.
    let overall = match selection.expires_at() {
        Some(end) => overall.min(
            Instant::now()
                + (UNIX_EPOCH + Duration::from_secs(end))
                    .duration_since(SystemTime::now())
                    .unwrap_or_default(),
        ),
        None => overall,
    };
    let preparation = preparation.min(overall);
    // JSON escaping a bounded ASCII SSHSIG can add at most two bytes per byte.
    if selection
        .signing_bytes()
        .len()
        .checked_add(2 * 65536 + 1024)
        .is_none_or(|size| size > 1048576)
    {
        return Err(failure(ErrorCode::Oversized, ErrorLayer::Request));
    }
    if cancel.is_cancelled() || Instant::now() >= preparation {
        return Err(if cancel.is_cancelled() {
            failure(ErrorCode::Cancelled, ErrorLayer::Request)
        } else {
            failure(ErrorCode::Timeout, ErrorLayer::Tool)
        });
    }
    let endpoint = tempfile::Builder::new()
        .prefix("signet-agent-")
        .tempdir()
        .map_err(Error::io_at(ErrorLayer::Tool))?;
    let socket = endpoint.path().join("agent.sock");
    let listener =
        std::os::unix::net::UnixListener::bind(&socket).map_err(Error::io_at(ErrorLayer::Tool))?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
        .map_err(Error::io_at(ErrorLayer::Tool))?;
    listener
        .set_nonblocking(true)
        .map_err(Error::io_at(ErrorLayer::Tool))?;
    let (events, mut receive) = mpsc::channel::<GrantRequest>(1);
    session.write_attempt_request()?;
    let payload = session.payload_path();
    let public = endpoint.path().join("selected.pub");
    ix_signet::session::write_new(&public, selection.public_key(), ErrorLayer::Tool)?;
    let namespace = selection.namespace().to_owned();
    let child_tool = tool.path().to_owned();
    let shutdown = CancellationToken::new();
    let result = std::thread::scope(|scope| {
        let runtime_cancel = cancel.clone();
        let runtime_shutdown = shutdown.clone();
        let runtime_limits = limits.clone();
        let thread = scope.spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            match runtime {
                Ok(runtime) => runtime.block_on(run(
                    listener,
                    Invocation {
                        socket: &socket,
                        public: &public,
                        payload: &payload,
                        tool: &child_tool,
                        namespace: &namespace,
                    },
                    approved,
                    key,
                    events,
                    RunControl {
                        cancel: runtime_cancel,
                        shutdown: runtime_shutdown,
                    },
                    overall,
                    runtime_limits,
                )),
                Err(_) => RunResult {
                    exit: None,
                    result: Err(failure(ErrorCode::Unavailable, ErrorLayer::Tool)),
                },
            }
        });
        let grant = receive.blocking_recv();
        let mut admission_failure = None;
        let admission = match grant {
            Some(grant) => {
                if cancel.is_cancelled() {
                    Err(failure(ErrorCode::Cancelled, ErrorLayer::Request))
                } else if Instant::now() >= overall {
                    Err(failure(ErrorCode::Timeout, ErrorLayer::Tool))
                } else {
                    let admission_end = overall.min(Instant::now() + limits.preparation);
                    let check = || check_phase(&cancel, admission_end);
                    workflow::begin_sign_work_guarded(
                        session,
                        &tool.clone().with_deadline(admission_end),
                        policy,
                        &selection,
                        OperatorAction::Unknown,
                        &check,
                    )
                    .inspect(|_| {
                        if let Err(error) = check() {
                            admission_failure = Some(error);
                            shutdown.cancel();
                        } else if grant.send(()).is_err() {
                            shutdown.cancel();
                        }
                    })
                }
            }
            None => Err(if cancel.is_cancelled() {
                failure(ErrorCode::Cancelled, ErrorLayer::Request)
            } else {
                failure(ErrorCode::Interrupted, ErrorLayer::Tool)
            }),
        };
        if admission.is_err() {
            shutdown.cancel();
        }
        let RunResult { exit, result } = thread.join().unwrap_or_else(|_| RunResult {
            exit: None,
            result: Err(failure(ErrorCode::Interrupted, ErrorLayer::Tool)),
        });
        let result = match admission_failure {
            Some(error) => Err(error),
            None => result,
        };
        match admission {
            Ok(ticket) => {
                let evidence = match &result {
                    Ok(_) if !cancel.is_cancelled() => CompletionEvidence::observed(exit),
                    _ => {
                        let error = result
                            .err()
                            .unwrap_or_else(|| failure(ErrorCode::Cancelled, ErrorLayer::Request));
                        let evidence = CompletionEvidence::unknown(exit, error);
                        let evidence = if cancel.is_cancelled() {
                            evidence.with_operator_action(OperatorAction::CancelAttempted)
                        } else {
                            evidence
                        };
                        return ticket
                            .complete(tool, policy, evidence)
                            .and(Err(failure(ErrorCode::Interrupted, ErrorLayer::Tool)));
                    }
                };
                let verification_end = overall.min(Instant::now() + limits.verification);
                ticket.complete_guarded(
                    &tool.clone().with_deadline(verification_end),
                    policy,
                    evidence,
                    &|| check_phase(&cancel, verification_end),
                )?;
                let mut report = result?;
                report.tickets = 1;
                Ok(report)
            }
            Err(error) => match result {
                Err(transport) if error.code == ErrorCode::Interrupted => Err(transport),
                _ => Err(error),
            },
        }
    });
    let cleanup = endpoint.close().map_err(Error::io_at(ErrorLayer::Tool));
    match (result, cleanup) {
        (Err(mut error), Err(cleanup)) => {
            error.context.insert(
                "endpoint_cleanup_failure".into(),
                cleanup.code.as_str().into(),
            );
            Err(error)
        }
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(error),
        (Ok(report), Ok(())) => Ok(report),
    }
}

#[implements("FR-011-AC-5")]
async fn drain(mut input: impl AsyncRead + Unpin) -> Result<()> {
    let mut count = 0usize;
    let mut bytes = [0u8; 4096];
    loop {
        let read = input
            .read(&mut bytes)
            .await
            .map_err(Error::io_at(ErrorLayer::Tool))?;
        if read == 0 {
            return Ok(());
        }
        count = count
            .checked_add(read)
            .ok_or_else(|| failure(ErrorCode::Oversized, ErrorLayer::Request))?;
        if count > OUTPUT_LIMIT {
            return Err(failure(ErrorCode::Oversized, ErrorLayer::Request));
        }
    }
}

#[implements("FR-011-AC-3", "FR-011-AC-4", "FR-011-AC-5", "FR-011-AC-6")]
async fn serve(
    listener: UnixListener,
    approved: Approved,
    key: SoftwareKey,
    events: mpsc::Sender<GrantRequest>,
    cancel: CancellationToken,
    stop: CancellationToken,
    deadlines: Deadlines,
    limits: Limits,
) -> Result<Qualification> {
    let Deadlines {
        phase: mut end,
        overall,
    } = deadlines;
    let mut stats = Qualification::default();
    let mut signed = false;
    #[cfg(test)]
    let mut gate = key.gate;
    loop {
        if stats.connections >= 4 {
            return Err(failure(ErrorCode::Oversized, ErrorLayer::Request));
        }
        let (socket, _) = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(failure(ErrorCode::Cancelled, ErrorLayer::Request)),
            _ = stop.cancelled() => return Ok(stats),
            _ = tokio::time::sleep_until(end) => return Err(failure(ErrorCode::Timeout, ErrorLayer::Tool)),
            accepted = listener.accept() => accepted.map_err(Error::io_at(ErrorLayer::Tool))?,
        };
        stats.connections += 1;
        let mut framed = LengthDelimitedCodec::builder()
            .max_frame_length(FRAME_LIMIT)
            .new_framed(socket);
        loop {
            if stats.frames >= 8 {
                return Err(failure(ErrorCode::Oversized, ErrorLayer::Request));
            }
            let frame = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(failure(ErrorCode::Cancelled, ErrorLayer::Request)),
                _ = stop.cancelled() => return Ok(stats),
                _ = tokio::time::sleep_until(end) => return Err(failure(ErrorCode::Timeout, ErrorLayer::Tool)),
                frame = framed.next() => frame,
            };
            let Some(frame) = frame else {
                break;
            };
            let frame = frame.map_err(|_| failure(ErrorCode::Invalid, ErrorLayer::Request))?;
            stats.frames += 1;
            let response = match approved.decode(&frame)? {
                Request::RequestIdentities => Response::IdentitiesAnswer(vec![Identity {
                    credential: approved.credential.clone(),
                    comment: "software qualification only".into(),
                }]),
                Request::SignRequest(_) if !signed => {
                    signed = true;
                    let (grant, admitted) = oneshot::channel();
                    events
                        .try_send(grant)
                        .map_err(|_| failure(ErrorCode::Interrupted, ErrorLayer::Tool))?;
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return Err(failure(ErrorCode::Cancelled, ErrorLayer::Request)),
                        _ = stop.cancelled() => return Ok(stats),
                        _ = tokio::time::sleep_until(end) => return Err(failure(ErrorCode::Timeout, ErrorLayer::Tool)),
                        result = admitted => result.map_err(|_| failure(ErrorCode::Interrupted, ErrorLayer::Tool))?,
                    }
                    end = overall;
                    let signing_key = Arc::clone(&key.key);
                    let data = approved.data.clone();
                    stats.callbacks += 1;
                    let reply_end = (tokio::time::Instant::now() + limits.reply).min(end);
                    #[cfg(test)]
                    if let Some(gate) = gate.take() {
                        let _ = gate.started.send(());
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return Err(failure(ErrorCode::Cancelled, ErrorLayer::Request)),
                            _ = stop.cancelled() => return Ok(stats),
                            _ = tokio::time::sleep_until(reply_end) => return Err(failure(ErrorCode::Timeout, ErrorLayer::Tool)),
                            released = gate.release => released.map_err(|_| failure(ErrorCode::Interrupted, ErrorLayer::Tool))?,
                        }
                    }
                    let mut signing = tokio::task::spawn_blocking(move || {
                        signing_key
                            .try_sign(&data)
                            .map_err(|_| failure(ErrorCode::Signature, ErrorLayer::Provider))
                    });
                    let signature = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => { let _ = signing.await; return Err(failure(ErrorCode::Cancelled, ErrorLayer::Request)); },
                        _ = stop.cancelled() => { let _ = signing.await; return Ok(stats); },
                        _ = tokio::time::sleep_until(reply_end) => { let _ = signing.await; return Err(failure(ErrorCode::Timeout, ErrorLayer::Tool)); },
                        signature = &mut signing => signature.map_err(|_| failure(ErrorCode::Interrupted, ErrorLayer::Tool))??,
                    };
                    end = overall.min(tokio::time::Instant::now() + limits.waiting);
                    Response::SignResponse(signature)
                }
                _ => return Err(failure(ErrorCode::Invalid, ErrorLayer::Request)),
            };
            let bytes = encode(&response)?;
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(failure(ErrorCode::Cancelled, ErrorLayer::Request)),
                _ = stop.cancelled() => return Ok(stats),
                _ = tokio::time::sleep_until(end) => return Err(failure(ErrorCode::Timeout, ErrorLayer::Tool)),
                sent = framed.send(bytes.as_slice()) => sent.map_err(|_| failure(ErrorCode::Interrupted, ErrorLayer::Tool))?,
            }
        }
    }
}

#[implements("FR-011-AC-4", "FR-011-AC-5", "FR-011-AC-6")]
async fn run(
    listener: std::os::unix::net::UnixListener,
    invocation: Invocation<'_>,
    approved: Approved,
    key: SoftwareKey,
    events: mpsc::Sender<GrantRequest>,
    control: RunControl,
    overall: Instant,
    limits: Limits,
) -> RunResult {
    let RunControl { cancel, shutdown } = control;
    let Invocation {
        socket,
        public,
        payload,
        tool,
        namespace,
    } = invocation;
    let mut exit = None;
    let result = async {
        let listener = UnixListener::from_std(listener).map_err(Error::io_at(ErrorLayer::Tool))?;
        let end = tokio::time::Instant::from_std(overall.min(Instant::now() + limits.waiting));
        let stop = CancellationToken::new();
        let mut child = Command::new(tool).args(["-Y", "sign", "-f"]).arg(public).args(["-n", namespace, "-O", "hashalg=sha512"]).arg(payload)
            .env_remove("SSH_SK_PROVIDER").env_remove("SSH_ASKPASS").env_remove("DISPLAY").env("SSH_ASKPASS_REQUIRE", "never").env("SSH_AUTH_SOCK", socket)
            .env("LC_ALL", "C").env("TZ", "UTC").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true).spawn().map_err(|_| failure(ErrorCode::Unavailable, ErrorLayer::Tool))?;
        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            child.start_kill().map_err(Error::io_at(ErrorLayer::Tool))?;
            let _ = child.wait().await.map_err(Error::io_at(ErrorLayer::Tool))?;
            return Err(failure(ErrorCode::Unavailable, ErrorLayer::Tool));
        };
        let mut io = Box::pin(async move { tokio::try_join!(drain(stdout), drain(stderr)) });
        let mut io_done = false;
        let mut server = tokio::spawn(serve(listener, approved, key, events, cancel.clone(), stop.clone(), Deadlines { phase: end, overall: tokio::time::Instant::from_std(overall) }, limits.clone()));
        let mut server_done = None;
        let outcome = loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break Err(failure(ErrorCode::Cancelled, ErrorLayer::Request)),
                _ = shutdown.cancelled() => break Err(failure(ErrorCode::Interrupted, ErrorLayer::Tool)),
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(overall)) => break Err(failure(ErrorCode::Timeout, ErrorLayer::Tool)),
                observed = child.wait() => { match observed { Ok(status) => { exit = status.code(); break Ok(()); }, Err(error) => break Err(Error::io_at(ErrorLayer::Tool)(error)) } },
                result = &mut io, if !io_done => { io_done = true; match result { Ok(_) => {}, Err(error) => break Err(error) } },
                result = &mut server => { server_done = Some(result); break Ok(()); },
            }
        };
        let teardown_end = teardown_deadline(tokio::time::Instant::from_std(overall), limits.teardown);
        stop.cancel();
        let reaped = async {
            if child.try_wait().map_err(Error::io_at(ErrorLayer::Tool))?.is_none() { child.start_kill().map_err(Error::io_at(ErrorLayer::Tool))?; }
            let observed = child.wait().await.map_err(Error::io_at(ErrorLayer::Tool))?;
            if exit.is_none() { exit = observed.code(); }
            Ok::<_, Error>(())
        }.await;
        let stats = match server_done { Some(result) => result, None => server.await }.map_err(|_| failure(ErrorCode::Interrupted, ErrorLayer::Tool))?;
        let drained = if io_done { Ok(()) } else { finish_output(async { (&mut io).await.map(|_| ()) }, teardown_end).await };
        outcome?;
        reaped?;
        drained?;
        let stats = stats?;
        if exit != Some(0) || stats.callbacks != 1 { return Err(failure(ErrorCode::Signature, ErrorLayer::Tool)); }
        Ok(stats)
    }.await;
    RunResult { exit, result }
}

#[cfg(test)]
mod tests;
