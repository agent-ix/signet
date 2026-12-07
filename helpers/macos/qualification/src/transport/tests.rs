// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
use super::*;
use ix_signet::acceptance::SelectedPolicy;
use ix_signet::{
    enrollment::{EnrolledKey, Enrollment, PublicKey},
    identity::IdentitySnapshot,
    keys::{KeyRole, KeyType},
    openssh::AuthenticatorClass,
    session::{self, SignStage, Stage, VerifiedStep},
    statement::{
        digest, Profile, Purpose, Request as SigningRequest, Statement, StatementFields, NAMESPACES,
    },
};
use std::time::{SystemTime, UNIX_EPOCH};

fn verified(session: &Session) -> VerifiedStep {
    session.record().signing().unwrap().steps[0]
        .verified
        .clone()
        .unwrap()
}
use ix_trace_rs::trace;

struct Policy {
    enrollment: Enrollment,
    allowed: Vec<u8>,
}
impl IdentityPolicy for Policy {
    fn snapshot(&self) -> Result<IdentitySnapshot> {
        Ok(IdentitySnapshot {
            enrollment: self.enrollment.clone(),
            allowed_signers: self.allowed.clone(),
        })
    }
}
struct Fixture {
    directory: tempfile::TempDir,
    tool: OpenSsh,
    policy: Policy,
    session: Session,
    key: SoftwareKey,
}
impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let key = SoftwareKey::generate().unwrap();
        let public = directory.path().join("policy.pub");
        session::write_new(
            &public,
            key.public_key().unwrap().as_bytes(),
            ix_signet::ErrorLayer::Session,
        )
        .unwrap();
        let handle = directory.path().join("reference-only");
        session::write_new(
            &handle,
            b"software key lives only in memory",
            ix_signet::ErrorLayer::Session,
        )
        .unwrap();
        let tool = OpenSsh::new(Path::new("/usr/bin/ssh-keygen")).unwrap();
        let fingerprint = tool.fingerprint(&public).unwrap();
        let enrollment = Enrollment::new(
            "operator",
            vec![EnrolledKey {
                public: PublicKey {
                    role: KeyRole::Primary,
                    mode: SignerMode::Software,
                    key_type: KeyType::Ecdsa,
                    declared_class: AuthenticatorClass::Software,
                    fingerprint,
                    allowed_signers_line: format!(
                        "operator namespaces=\"{}\" {}",
                        NAMESPACES.join(","),
                        key.public_key().unwrap().trim_end()
                    ),
                },
                handle,
                public_key: public,
                native_identity: None,
                passphrase_protected: false,
            }],
        )
        .unwrap();
        let policy = Policy {
            allowed: enrollment.allowed_signers(),
            enrollment,
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let statement = Statement::try_from(StatementFields {
            version: 2,
            purpose: Purpose::CliApproval {
                command: "cargo check".into(),
                working_directory: "/src".into(),
            },
            audience: "local".into(),
            subject_digest: digest(b"subject"),
            principal: "operator".into(),
            signers: policy.enrollment.signers(),
            request_id: uuid::Uuid::new_v4().to_string(),
            nonce: Some(uuid::Uuid::new_v4().to_string()),
            issued_at: now,
            expires_at: Some(now + 600),
        })
        .unwrap();
        let session = workflow::import_request(
            &directory.path().join("sessions"),
            &tool,
            &policy,
            SigningRequest::new(statement, Profile::FullV2).unwrap(),
        )
        .unwrap();
        Self {
            directory,
            tool,
            policy,
            session,
            key,
        }
    }
}

/// PM-173.
#[test]
#[trace("FR-011-AC-1", "FR-011-AC-3", "FR-011-AC-5", "FR-011-AC-6")]
fn stock_openssh_uses_one_agent_grant_and_software_callback() {
    let mut fixture = Fixture::new();
    let before = fixture
        .session
        .record()
        .signing()
        .unwrap()
        .request
        .signing_bytes()
        .unwrap();
    let payload = fixture.session.payload_path();
    assert!(!payload.exists());
    assert!(!fixture.directory.path().join("policy").exists());
    let report = qualify(
        &mut fixture.session,
        &fixture.tool,
        &fixture.policy,
        fixture.key,
        CancellationToken::new(),
        Limits::default(),
    )
    .unwrap();
    assert_eq!((report.tickets, report.callbacks), (1, 1));
    assert_eq!(
        fixture.session.record().stage(),
        Stage::Sign(SignStage::Verified)
    );
    assert_eq!(std::fs::read(payload).unwrap(), before);
    let verification = verified(&fixture.session).verification;
    assert!(verification.signature_valid && verification.principal_trusted);
    let id = fixture.session.record().session_id;
    drop(fixture.session);
    let view = session::SessionView::read(&fixture.directory.path().join("sessions"), id).unwrap();
    let evidence = workflow::export(
        &view,
        &fixture.tool,
        &fixture.policy,
        &SelectedPolicy::built_in().unwrap(),
    )
    .unwrap();
    let signature = &evidence.verification.signatures()[0];
    assert_eq!(signature.declared_class, AuthenticatorClass::Software);
    assert_eq!(signature.user_present, None);
    assert_eq!(signature.user_verified, None);
    let verdict = serde_json::to_value(&evidence.verification).unwrap();
    assert_eq!(verdict["helper_enrollment_trusted"], false);
    assert_eq!(verdict["trusted_display"], false);
}

/// PM-175.
#[test]
#[trace("FR-011-AC-3", "FR-011-AC-4")]
fn exact_typed_admission_refuses_mutations_and_hostile_inner_lengths() {
    let fixture = Fixture::new();
    let selection =
        workflow::prepare_sign(&fixture.session, &fixture.tool, &fixture.policy).unwrap();
    let approved = Approved::new(&selection, &fixture.key).unwrap();
    assert!(matches!(
        approved.decode(&approved.identity).unwrap(),
        Request::RequestIdentities
    ));
    assert!(matches!(
        approved.decode(&approved.sign).unwrap(),
        Request::SignRequest(_)
    ));
    for index in 0..approved.sign.len() {
        let mut changed = approved.sign.clone();
        changed[index] ^= 0xff;
        assert!(approved.decode(&changed).is_err(), "mutation {index}");
    }
    let mut trailing = approved.sign.clone();
    trailing.push(0);
    assert!(approved.decode(&trailing).is_err());
    for body in [
        vec![13, 0, 15, 255, 255],
        vec![17, 0, 15, 255, 255],
        vec![27, 0, 15, 255, 255],
        vec![11, 0],
    ] {
        assert!(approved.decode(&body).is_err());
    }
    let wrong = SoftwareKey::generate().unwrap();
    let wrong_key = encode(&Request::SignRequest(SignRequest {
        credential: PublicCredential::Key(wrong.key.public_key().key_data().clone()),
        data: approved.data.clone(),
        flags: 0,
    }))
    .unwrap();
    assert!(approved.decode(&wrong_key).is_err());
    let mut builder = ssh_key::certificate::Builder::new(
        vec![1; 32],
        fixture.key.key.public_key().key_data().clone(),
        100,
        200,
    )
    .unwrap();
    builder.valid_principal("operator").unwrap();
    let certificate = builder.sign(fixture.key.key.as_ref()).unwrap();
    let certificate_request = encode(&Request::SignRequest(SignRequest {
        credential: PublicCredential::Cert(Box::new(certificate)),
        data: approved.data.clone(),
        flags: 0,
    }))
    .unwrap();
    assert!(approved.decode(&certificate_request).is_err());
    assert_eq!(
        fixture.session.record().stage(),
        Stage::Sign(SignStage::NotStarted)
    );
}

/// PM-174.
#[test]
#[trace("FR-011-AC-5", "FR-011-AC-6")]
fn cancelled_before_work_has_no_signature_or_local_key_fallback() {
    let mut fixture = Fixture::new();
    let cancel = CancellationToken::new();
    cancel.cancel();
    assert_eq!(
        qualify(
            &mut fixture.session,
            &fixture.tool,
            &fixture.policy,
            fixture.key,
            cancel,
            Limits::default()
        )
        .unwrap_err()
        .code,
        ErrorCode::Cancelled
    );
    assert_eq!(
        fixture.session.record().stage(),
        Stage::Sign(SignStage::NotStarted)
    );
    assert!(!fixture.session.signature_path().exists());
}

/// PM-176.
#[test]
#[trace("FR-011-AC-1", "FR-011-AC-2", "FR-011-AC-5")]
fn cancellation_at_port_barrier_observes_durable_begin_and_reaps_child() {
    let mut fixture = Fixture::new();
    let checkpoint = fixture.session.directory().join("session.json");
    let payload = fixture
        .session
        .payload_path()
        .to_string_lossy()
        .into_owned();
    let (started, observed) = oneshot::channel();
    let (_release, released) = oneshot::channel();
    fixture.key.gate = Some(PortGate {
        started,
        release: released,
    });
    let cancel = CancellationToken::new();
    let external = cancel.clone();
    std::thread::scope(|scope| {
        let operation = scope.spawn(|| {
            qualify(
                &mut fixture.session,
                &fixture.tool,
                &fixture.policy,
                fixture.key,
                cancel,
                Limits::default(),
            )
        });
        observed.blocking_recv().unwrap();
        let record: session::SessionRecord =
            serde_json::from_slice(&std::fs::read(checkpoint).unwrap()).unwrap();
        assert_eq!(record.stage(), Stage::Sign(SignStage::AwaitingHuman));
        let processes = std::process::Command::new("/bin/ps")
            .args(["-axo", "pid=,command="])
            .output()
            .unwrap();
        assert!(processes.status.success());
        let processes = String::from_utf8(processes.stdout).unwrap();
        let child = processes
            .lines()
            .find(|line| line.contains(&payload) && line.contains("ssh-keygen"))
            .unwrap();
        let mut fields = child.split_whitespace();
        let pid = fields.next().unwrap().parse::<u32>().unwrap();
        let public = fields
            .find(|field| field.ends_with("/selected.pub"))
            .unwrap();
        let endpoint = Path::new(public).parent().unwrap().to_owned();
        assert!(endpoint.join("agent.sock").exists());
        assert!(!endpoint.join("selected").exists());
        external.cancel();
        assert_eq!(
            operation.join().unwrap().unwrap_err().code,
            ErrorCode::Cancelled
        );
        let reaped = std::process::Command::new("/bin/ps")
            .args(["-p", &pid.to_string(), "-o", "pid="])
            .output()
            .unwrap();
        assert!(!reaped.status.success());
        assert!(!endpoint.exists());
    });
    assert_eq!(
        fixture.session.record().stage(),
        Stage::Sign(SignStage::UnknownInteraction)
    );
    assert_eq!(
        fixture.session.record().operator_action(),
        OperatorAction::CancelAttempted
    );
    assert!(fixture
        .session
        .record()
        .attempt()
        .unwrap()
        .verification
        .is_none());
    assert!(!fixture.session.signature_path().exists());
}

#[test]
#[trace("FR-011-AC-5", "FR-011-AC-6")]
fn real_child_cannot_fall_back_to_a_secret_when_the_only_port_refuses() {
    let mut fixture = Fixture::new();
    let (started, mut observed) = oneshot::channel();
    let (release, released) = oneshot::channel();
    drop(release);
    fixture.key.gate = Some(PortGate {
        started,
        release: released,
    });
    assert_eq!(
        qualify(
            &mut fixture.session,
            &fixture.tool,
            &fixture.policy,
            fixture.key,
            CancellationToken::new(),
            Limits::default()
        )
        .unwrap_err()
        .code,
        ErrorCode::Interrupted
    );
    assert!(observed.try_recv().is_ok());
    assert!(!fixture.session.signature_path().exists());
    assert_eq!(
        fixture.session.record().stage(),
        Stage::Sign(SignStage::UnknownInteraction)
    );
    assert_eq!(
        fixture.session.record().operator_action(),
        OperatorAction::Unknown
    );
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

struct Agent {
    task: tokio::task::JoinHandle<Result<Qualification>>,
    events: mpsc::Receiver<GrantRequest>,
    socket: std::path::PathBuf,
    cancel: CancellationToken,
    _directory: tempfile::TempDir,
}
impl Agent {
    fn start(approved: Approved, key: SoftwareKey, limits: Limits) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("agent");
        let listener = UnixListener::bind(&socket).unwrap();
        let cancel = CancellationToken::new();
        let stop = CancellationToken::new();
        let (send, events) = mpsc::channel(1);
        let end = tokio::time::Instant::now() + limits.waiting;
        let overall = tokio::time::Instant::now() + limits.overall;
        let task = tokio::spawn(serve(
            listener,
            approved,
            key,
            send,
            cancel.clone(),
            stop.clone(),
            Deadlines {
                phase: end,
                overall,
            },
            limits,
        ));
        Self {
            task,
            events,
            socket,
            cancel,
            _directory: directory,
        }
    }
}

/// PM-175.
#[test]
#[trace("FR-011-AC-3", "FR-011-AC-4")]
fn real_socket_refuses_outer_inner_truncated_and_trailing_frames_before_grant() {
    let fixture = Fixture::new();
    let selection =
        workflow::prepare_sign(&fixture.session, &fixture.tool, &fixture.policy).unwrap();
    let expected = Approved::new(&selection, &fixture.key).unwrap().sign;
    let mut malformed = vec![
        vec![13, 0, 15, 255, 255],
        vec![17, 0, 15, 255, 255],
        vec![27, 0, 15, 255, 255],
    ];
    let mut trailing = expected.clone();
    trailing.push(0);
    malformed.push(trailing);
    // Credential and data inner prefixes each exceed the remaining body.
    let mut data_length = expected.clone();
    data_length[109..113].copy_from_slice(&[0, 15, 255, 255]);
    malformed.push(data_length);
    runtime().block_on(async {
        for body in malformed {
            let key = SoftwareKey {
                key: Arc::clone(&fixture.key.key),
                gate: None,
            };
            let mut agent = Agent::start(
                Approved::new(&selection, &key).unwrap(),
                key,
                Limits::default(),
            );
            let socket = tokio::net::UnixStream::connect(&agent.socket)
                .await
                .unwrap();
            let mut framed = LengthDelimitedCodec::builder()
                .max_frame_length(FRAME_LIMIT)
                .new_framed(socket);
            framed.send(body.as_slice()).await.unwrap();
            assert_eq!(
                agent.task.await.unwrap().unwrap_err().code,
                ErrorCode::Invalid
            );
            assert!(agent.events.recv().await.is_none());
        }
        for bytes in [vec![0, 0, 64, 1], vec![0, 0, 0, 5, 13]] {
            let key = SoftwareKey {
                key: Arc::clone(&fixture.key.key),
                gate: None,
            };
            let mut agent = Agent::start(
                Approved::new(&selection, &key).unwrap(),
                key,
                Limits::default(),
            );
            let mut socket = tokio::net::UnixStream::connect(&agent.socket)
                .await
                .unwrap();
            use tokio::io::AsyncWriteExt;
            socket.write_all(&bytes).await.unwrap();
            socket.shutdown().await.unwrap();
            assert_eq!(
                agent.task.await.unwrap().unwrap_err().code,
                ErrorCode::Invalid
            );
            assert!(agent.events.recv().await.is_none());
        }
    });
}

/// PM-175.
#[test]
#[trace("FR-011-AC-3", "FR-011-AC-4", "FR-011-AC-5")]
fn socket_budgets_and_second_sign_never_issue_another_grant() {
    let fixture = Fixture::new();
    let selection =
        workflow::prepare_sign(&fixture.session, &fixture.tool, &fixture.policy).unwrap();
    runtime().block_on(async {
        let approved = Approved::new(&selection, &fixture.key).unwrap();
        let body = approved.sign.clone();
        let mut agent = Agent::start(
            approved,
            SoftwareKey {
                key: Arc::clone(&fixture.key.key),
                gate: None,
            },
            Limits::default(),
        );
        let socket = tokio::net::UnixStream::connect(&agent.socket)
            .await
            .unwrap();
        let mut framed = LengthDelimitedCodec::builder()
            .max_frame_length(FRAME_LIMIT)
            .new_framed(socket);
        framed.send(body.as_slice()).await.unwrap();
        agent.events.recv().await.unwrap().send(()).unwrap();
        let response = framed.next().await.unwrap().unwrap();
        let mut reader = response.as_ref();
        assert!(matches!(
            Response::decode(&mut reader).unwrap(),
            Response::SignResponse(_)
        ));
        reader.finish(()).unwrap();
        framed.send(body.as_slice()).await.unwrap();
        assert_eq!(
            agent.task.await.unwrap().unwrap_err().code,
            ErrorCode::Invalid
        );
        assert!(agent.events.recv().await.is_none());

        let approved = Approved::new(&selection, &fixture.key).unwrap();
        let body = approved.identity.clone();
        let mut agent = Agent::start(
            approved,
            SoftwareKey {
                key: Arc::clone(&fixture.key.key),
                gate: None,
            },
            Limits::default(),
        );
        let socket = tokio::net::UnixStream::connect(&agent.socket)
            .await
            .unwrap();
        let mut framed = LengthDelimitedCodec::builder()
            .max_frame_length(FRAME_LIMIT)
            .new_framed(socket);
        for _ in 0..8 {
            framed.send(body.as_slice()).await.unwrap();
            assert!(framed.next().await.unwrap().is_ok());
        }
        assert_eq!(
            agent.task.await.unwrap().unwrap_err().code,
            ErrorCode::Oversized
        );
        assert!(agent.events.recv().await.is_none());

        let approved = Approved::new(&selection, &fixture.key).unwrap();
        let body = approved.identity.clone();
        let mut agent = Agent::start(
            approved,
            SoftwareKey {
                key: Arc::clone(&fixture.key.key),
                gate: None,
            },
            Limits::default(),
        );
        for _ in 0..4 {
            let socket = tokio::net::UnixStream::connect(&agent.socket)
                .await
                .unwrap();
            let mut framed = LengthDelimitedCodec::builder()
                .max_frame_length(FRAME_LIMIT)
                .new_framed(socket);
            framed.send(body.as_slice()).await.unwrap();
            assert!(framed.next().await.unwrap().is_ok());
        }
        assert_eq!(
            agent.task.await.unwrap().unwrap_err().code,
            ErrorCode::Oversized
        );
        assert!(agent.events.recv().await.is_none());
    });
}

/// PM-176.
#[test]
#[trace("FR-011-AC-5")]
fn admission_read_and_reply_deadlines_cancel_without_sleep_or_late_success() {
    let fixture = Fixture::new();
    let selection =
        workflow::prepare_sign(&fixture.session, &fixture.tool, &fixture.policy).unwrap();
    runtime().block_on(async {
        let key = SoftwareKey {
            key: Arc::clone(&fixture.key.key),
            gate: None,
        };
        let agent = Agent::start(
            Approved::new(&selection, &key).unwrap(),
            key,
            Limits::default(),
        );
        agent.cancel.cancel();
        assert_eq!(
            agent.task.await.unwrap().unwrap_err().code,
            ErrorCode::Cancelled
        );

        let key = SoftwareKey {
            key: Arc::clone(&fixture.key.key),
            gate: None,
        };
        let agent = Agent::start(
            Approved::new(&selection, &key).unwrap(),
            key,
            Limits::default(),
        );
        let _socket = tokio::net::UnixStream::connect(&agent.socket)
            .await
            .unwrap();
        agent.cancel.cancel();
        assert_eq!(
            agent.task.await.unwrap().unwrap_err().code,
            ErrorCode::Cancelled
        );

        let (started, observed) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let key = SoftwareKey {
            key: Arc::clone(&fixture.key.key),
            gate: Some(PortGate {
                started,
                release: released,
            }),
        };
        let approved = Approved::new(&selection, &key).unwrap();
        let body = approved.sign.clone();
        let mut agent = Agent::start(approved, key, Limits::default());
        let socket = tokio::net::UnixStream::connect(&agent.socket)
            .await
            .unwrap();
        let mut framed = LengthDelimitedCodec::builder()
            .max_frame_length(FRAME_LIMIT)
            .new_framed(socket);
        framed.send(body.as_slice()).await.unwrap();
        agent.events.recv().await.unwrap().send(()).unwrap();
        observed.await.unwrap();
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(121)).await;
        assert_eq!(
            agent.task.await.unwrap().unwrap_err().code,
            ErrorCode::Timeout
        );
        assert!(release.send(()).is_err());
        tokio::time::resume();

        let key = SoftwareKey {
            key: Arc::clone(&fixture.key.key),
            gate: None,
        };
        let agent = Agent::start(
            Approved::new(&selection, &key).unwrap(),
            key,
            Limits {
                waiting: Duration::ZERO,
                ..Limits::default()
            },
        );
        assert_eq!(
            agent.task.await.unwrap().unwrap_err().code,
            ErrorCode::Timeout
        );
    });
}

#[test]
#[trace("FR-011-AC-5")]
fn concurrent_output_drain_refuses_excess_without_retaining_unbounded_output() {
    runtime().block_on(async {
        use tokio::io::AsyncWriteExt;
        let (mut out, read_out) = tokio::io::duplex(4096);
        let (mut err, read_err) = tokio::io::duplex(4096);
        let writer_out = tokio::spawn(async move {
            let _ = out.write_all(&vec![0; OUTPUT_LIMIT + 1]).await;
        });
        let writer_err = tokio::spawn(async move {
            let _ = err.write_all(&vec![0; OUTPUT_LIMIT + 1]).await;
        });
        let (stdout, stderr) = tokio::join!(drain(read_out), drain(read_err));
        assert_eq!(stdout.unwrap_err().code, ErrorCode::Oversized);
        assert_eq!(stderr.unwrap_err().code, ErrorCode::Oversized);
        writer_out.await.unwrap();
        writer_err.await.unwrap();
    });
}

struct BarrierPolicy<'a> {
    policy: &'a Policy,
    pause_at: usize,
    calls: std::sync::atomic::AtomicUsize,
    entered: std::sync::mpsc::SyncSender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}
struct BarrierRelease(Option<std::sync::mpsc::SyncSender<()>>);
impl BarrierRelease {
    fn release(&mut self) {
        self.0.take().unwrap().send(()).unwrap();
    }
}
impl Drop for BarrierRelease {
    fn drop(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.try_send(());
        }
    }
}
impl IdentityPolicy for BarrierPolicy<'_> {
    fn snapshot(&self) -> Result<IdentitySnapshot> {
        if self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1 == self.pause_at {
            self.entered.send(()).unwrap();
            self.release.lock().unwrap().recv().unwrap();
        }
        self.policy.snapshot()
    }
}

#[test]
#[trace("FR-011-AC-1", "FR-011-AC-2", "FR-011-AC-5")]
fn cancellation_inside_repeated_preflight_never_begins_or_grants_work() {
    let mut fixture = Fixture::new();
    let (entered, observed) = std::sync::mpsc::sync_channel(1);
    let (release, released) = std::sync::mpsc::sync_channel(1);
    let policy = BarrierPolicy {
        policy: &fixture.policy,
        pause_at: 2,
        calls: std::sync::atomic::AtomicUsize::new(0),
        entered,
        release: std::sync::Mutex::new(released),
    };
    let checkpoint = fixture.session.directory().join("session.json");
    let (started, callback) = oneshot::channel();
    let (_release_port, released_port) = oneshot::channel();
    fixture.key.gate = Some(PortGate {
        started,
        release: released_port,
    });
    let cancel = CancellationToken::new();
    let external = cancel.clone();
    std::thread::scope(|scope| {
        let mut release = BarrierRelease(Some(release));
        let operation = scope.spawn(|| {
            qualify(
                &mut fixture.session,
                &fixture.tool,
                &policy,
                fixture.key,
                cancel,
                Limits::default(),
            )
        });
        observed.recv_timeout(Duration::from_secs(5)).unwrap();
        external.cancel();
        release.release();
        assert_eq!(
            operation.join().unwrap().unwrap_err().code,
            ErrorCode::Cancelled
        );
    });
    assert!(callback.blocking_recv().is_err());
    let persisted: session::SessionRecord =
        serde_json::from_slice(&std::fs::read(checkpoint).unwrap()).unwrap();
    assert_eq!(persisted.stage(), Stage::Sign(SignStage::NotStarted));
    assert_eq!(
        fixture.session.record().stage(),
        Stage::Sign(SignStage::NotStarted)
    );
    assert!(!fixture.session.signature_path().exists());
}

#[test]
#[trace("FR-011-AC-2", "FR-011-AC-5", "FR-004-AC-5", "FR-004-AC-9")]
fn cancellation_inside_common_verification_keeps_exit_zero_unknown_until_explicit_resume() {
    let mut fixture = Fixture::new();
    let (entered, observed) = std::sync::mpsc::sync_channel(1);
    let (release, released) = std::sync::mpsc::sync_channel(1);
    let policy = BarrierPolicy {
        policy: &fixture.policy,
        pause_at: 3,
        calls: std::sync::atomic::AtomicUsize::new(0),
        entered,
        release: std::sync::Mutex::new(released),
    };
    let checkpoint = fixture.session.directory().join("session.json");
    let signature = fixture.session.signature_path();
    let cancel = CancellationToken::new();
    let external = cancel.clone();
    std::thread::scope(|scope| {
        let mut release = BarrierRelease(Some(release));
        let operation = scope.spawn(|| {
            qualify(
                &mut fixture.session,
                &fixture.tool,
                &policy,
                fixture.key,
                cancel,
                Limits::default(),
            )
        });
        observed.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(signature.exists());
        let persisted: session::SessionRecord =
            serde_json::from_slice(&std::fs::read(&checkpoint).unwrap()).unwrap();
        assert_eq!(persisted.stage(), Stage::Sign(SignStage::AwaitingHuman));
        assert!(persisted.attempt().unwrap().verification.is_none());
        external.cancel();
        release.release();
        assert_eq!(
            operation.join().unwrap().unwrap_err().code,
            ErrorCode::Cancelled
        );
    });
    let persisted: session::SessionRecord =
        serde_json::from_slice(&std::fs::read(checkpoint).unwrap()).unwrap();
    assert_eq!(
        persisted.stage(),
        Stage::Sign(SignStage::UnknownInteraction)
    );
    assert_eq!(persisted.attempt().unwrap().command_exit, Some(0));
    assert_eq!(persisted.operator_action(), OperatorAction::CancelAttempted);
    assert!(persisted.attempt().unwrap().verification.is_none());
    let bytes = std::fs::read(&signature).unwrap();
    workflow::reconcile(&mut fixture.session, &fixture.tool, &fixture.policy).unwrap();
    assert_eq!(
        fixture.session.record().stage(),
        Stage::Sign(SignStage::Verified)
    );
    assert_eq!(verified(&fixture.session).command_exit, Some(0));
    assert_eq!(
        fixture.session.record().operator_action(),
        OperatorAction::CancelAttempted
    );
    assert_eq!(std::fs::read(signature).unwrap(), bytes);
}

#[test]
#[trace("FR-011-AC-5")]
fn teardown_output_uses_one_deadline_clamped_to_remaining_overall_budget() {
    runtime().block_on(async {
        tokio::time::pause();
        let entry = tokio::time::Instant::now();
        let overall = entry + Duration::from_secs(2);
        let end = teardown_deadline(overall, Duration::from_secs(5));
        assert_eq!(end, overall);
        // Account for time already spent joining before output drain starts.
        tokio::time::advance(Duration::from_secs(1)).await;
        let (_writer, reader) = tokio::io::duplex(64);
        let pending = tokio::spawn(finish_output(drain(reader), end));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(pending.await.unwrap().unwrap_err().code, ErrorCode::Timeout);
        // Tokio's timer wheel resolves deadlines to a millisecond.
        assert!(tokio::time::Instant::now() <= overall + Duration::from_millis(1));
        let expired = teardown_deadline(overall, Duration::from_secs(5));
        let before = tokio::time::Instant::now();
        assert_eq!(
            finish_output(std::future::pending(), expired)
                .await
                .unwrap_err()
                .code,
            ErrorCode::Timeout
        );
        assert_eq!(tokio::time::Instant::now(), before);
    });
}
