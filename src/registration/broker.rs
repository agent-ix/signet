// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use std::fs::File;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use super::memory::LockedBytes;
use super::protocol::{self, string, Channel, Kind};
use super::scope::{self, ChildGroup};
use super::{
    engine, failed, Event, QualifiedWorker, Reply, Request, ScopeBinding, Secret, Unavailable,
    VerifiedCandidate, WorkerPhase,
};
use crate::enrollment::EnrollmentPlan;
use crate::keys::SignerMode;
use crate::openssh::OpenSsh;
use crate::{Error, ErrorCode, ErrorLayer, Result};
use ix_trace_rs::implements;
use sha2::{Digest, Sha256};

pub(super) struct Package {
    executable: PathBuf,
    selected: PathBuf,
    root: PathBuf,
}

impl Package {
    pub(super) fn provenance(&self) -> &'static str {
        match option_env!("SIGNET_REGISTRATION_PACKAGE_POLICY") {
            Some("linux-fixture-readonly-v1") => "openssh-10.6p2-registration-test-fixture-v1",
            _ => concat!(
                "openssh-10.6p2-internal-registration-v1/",
                env!("SIGNET_SOURCE_REVISION")
            ),
        }
    }

    fn admit(&self) -> std::result::Result<(), Unavailable> {
        let helper = self.root.join("openssh/libexec/ssh-sk-helper");
        if scope::package_is_bound(&self.root, [&self.executable, &self.selected, &helper]) {
            Ok(())
        } else {
            Err(Unavailable::Host)
        }
    }
}

#[implements("FR-007-AC-26", "NFR-001-AC-4")]
pub(super) fn qualify(
    tool: &OpenSsh,
    plan: &EnrollmentPlan,
) -> std::result::Result<QualifiedWorker, Unavailable> {
    let root = option_env!("SIGNET_REGISTRATION_PACKAGE_ROOT")
        .map(Path::new)
        .ok_or(Unavailable::Package)?;
    let package = Package {
        executable: root.join("signet"),
        selected: root.join("openssh/bin/ssh-keygen"),
        root: root.to_path_buf(),
    };
    if package.selected != tool.path() {
        return Err(Unavailable::Package);
    }
    if plan.keys().iter().any(|choice| !engine::supports(*choice)) {
        return Err(Unavailable::Route);
    }
    package.admit()?;
    Ok(QualifiedWorker {
        package,
        plan: plan.clone(),
    })
}

#[implements("NFR-001-AC-3", "NFR-001-AC-4", "NFR-001-AC-5")]
pub(super) fn run(
    worker: &QualifiedWorker,
    request: Request,
    scope_lock: &File,
    mut bind: impl FnMut(ScopeBinding) -> Result<()>,
    mut interact: impl FnMut(Event, Instant) -> Reply,
    cancelled: &AtomicBool,
) -> Result<VerifiedCandidate> {
    let deadline = request.deadline;
    if request.attempt.is_nil()
        || request.scope.is_nil()
        || !worker
            .plan
            .keys()
            .iter()
            .any(|choice| *choice == request.choice)
        || request.choice.mode() == SignerMode::MacosNative
    {
        return Err(failed());
    }
    worker.package.admit().map_err(|reason| {
        Error::new(ErrorCode::Unqualified, ErrorLayer::Tool, reason.to_string())
    })?;
    if !scope::protect_process() || !scope::lock(scope_lock) {
        return Err(failed());
    }
    let context = Launch {
        worker,
        request,
        scope_lock,
        deadline,
        cancelled,
    };
    let (mut channel, child) = context.start(WorkerPhase::Generation, &mut bind)?;
    let secret = collect_pair(&mut channel, &mut interact)?;
    let candidate = if request.choice.mode() == SignerMode::Software {
        channel.expect(Kind::Candidate)?
    } else {
        provider(&mut channel, &mut interact)?
    };
    child.reap(cancelled, deadline)?;
    let mut fields = candidate.as_slice();
    let private = string(&mut fields).ok_or_else(failed)?;
    let public = string(&mut fields)
        .filter(|_| fields.is_empty())
        .ok_or_else(failed)?;
    engine::validate_envelope(private, public, request.choice.key_type())?;
    continue_after(&channel, &mut interact, Event::Checking)?;
    drop(channel);
    let (mut channel, child) = context.start(WorkerPhase::Verification, &mut bind)?;
    verify(&mut channel, secret, private, public)?;
    child.reap(cancelled, deadline)?;
    channel.check()?;
    Ok(VerifiedCandidate {
        request,
        private: private.to_vec(),
        public: public.to_vec(),
        provenance: worker.provenance(),
    })
}

struct Launch<'a> {
    worker: &'a QualifiedWorker,
    request: Request,
    scope_lock: &'a File,
    deadline: Instant,
    cancelled: &'a AtomicBool,
}

impl Launch<'_> {
    fn start(
        &self,
        phase: WorkerPhase,
        bind: &mut impl FnMut(ScopeBinding) -> Result<()>,
    ) -> Result<(Channel<'_>, ChildGroup)> {
        protocol::check_attempt(self.deadline, self.cancelled)?;
        let (local, peer) = UnixStream::pair().map_err(|_| failed())?;
        let child = ChildGroup::spawn(
            &mut Command::new(&self.worker.package.executable),
            peer,
            self.scope_lock,
        )
        .map_err(|_| failed())?;
        #[cfg(target_os = "macos")]
        if !cfg!(test) && !scope::gated_image_matches(child.id(), &self.worker.package.executable) {
            return Err(failed());
        }
        let mut channel = Channel::new(local, self.request, phase, self.deadline, self.cancelled)?;
        bind(ScopeBinding {
            scope: self.request.scope,
            phase,
            process_group: child.id(),
            birth: scope::process_birth(child.id()),
        })?;
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        let millis = u64::try_from(remaining.as_millis()).map_err(|_| protocol::timeout())?;
        if millis == 0 {
            return Err(protocol::timeout());
        }
        channel.send(Kind::Start, &millis.to_be_bytes())?;
        Ok((channel, child))
    }
}

fn collect_pair(
    channel: &mut Channel<'_>,
    interact: &mut impl FnMut(Event, Instant) -> Reply,
) -> Result<Secret> {
    channel.expect_empty(Kind::Passphrase)?;
    let first = collect_secret(channel, interact, Event::RequestPassphrase)?;
    channel.expect_empty(Kind::Confirm)?;
    let second = secret_reply(ask_ui(channel, interact, Event::ConfirmPassphrase)?)?;
    if !first.matches(&second) {
        return Err(failed());
    }
    channel.send(Kind::Secret, second.wire())?;
    Ok(first)
}

fn collect_secret(
    channel: &mut Channel<'_>,
    interact: &mut impl FnMut(Event, Instant) -> Reply,
    event: Event,
) -> Result<Secret> {
    let value = secret_reply(ask_ui(channel, interact, event)?)?;
    channel.send(Kind::Secret, value.wire())?;
    Ok(value)
}

fn secret_reply(reply: Reply) -> Result<Secret> {
    match reply {
        Reply::Secret(value) if !value.is_empty() => Ok(value),
        Reply::Cancel => Err(protocol::cancelled()),
        _ => Err(failed()),
    }
}

fn ask_ui(
    channel: &Channel<'_>,
    interact: &mut impl FnMut(Event, Instant) -> Reply,
    event: Event,
) -> Result<Reply> {
    channel.check()?;
    let reply = interact(event, channel.deadline());
    channel.check()?;
    Ok(reply)
}

fn continue_after(
    channel: &Channel<'_>,
    interact: &mut impl FnMut(Event, Instant) -> Reply,
    event: Event,
) -> Result<()> {
    match ask_ui(channel, interact, event)? {
        Reply::Continue => Ok(()),
        Reply::Cancel => Err(protocol::cancelled()),
        Reply::Secret(_) => Err(failed()),
    }
}

fn provider(
    channel: &mut Channel<'_>,
    interact: &mut impl FnMut(Event, Instant) -> Reply,
) -> Result<LockedBytes> {
    begin_provider(channel, interact)?;
    let (mut status, mut body) = channel.receive()?;
    let requested_pin = status == Kind::Pin as u8 && body.is_empty();
    if requested_pin {
        drop(collect_secret(channel, interact, Event::RequestPin)?);
        begin_provider(channel, interact)?;
        (status, body) = channel.receive()?;
    }
    if status == Kind::DeviceFailure as u8 && body.is_empty() {
        return Err(protocol::device_failure());
    }
    if requested_pin && status == Kind::PinRejected as u8 && body.is_empty() {
        return Err(protocol::pin_rejected());
    }
    if status != Kind::ProviderDone as u8 || !body.is_empty() {
        return Err(failed());
    }
    continue_after(channel, interact, Event::ProviderComplete)?;
    channel.send(Kind::Continue, &[])?;
    channel.expect(Kind::Candidate)
}

fn begin_provider(
    channel: &mut Channel<'_>,
    interact: &mut impl FnMut(Event, Instant) -> Reply,
) -> Result<()> {
    channel.expect_empty(Kind::ProviderStarted)?;
    continue_after(channel, interact, Event::ProviderCallStarted)?;
    channel.send(Kind::Continue, &[])
}

fn verify(channel: &mut Channel<'_>, secret: Secret, private: &[u8], public: &[u8]) -> Result<()> {
    let length = |bytes: &[u8]| {
        u32::try_from(bytes.len())
            .map(u32::to_be_bytes)
            .map_err(|_| failed())
    };
    channel.send_parts(
        Kind::Verify,
        &[
            &length(secret.wire())?,
            secret.wire(),
            &length(private)?,
            private,
            &length(public)?,
            public,
        ],
    )?;
    drop(secret);
    let result = channel.expect(Kind::Verified)?;
    let digest = Sha256::digest(private);
    if result.get(..digest.len()) != Some(&digest[..]) || result.get(digest.len()..) != Some(public)
    {
        return Err(failed());
    }
    Ok(())
}

pub(super) fn worker_entry() -> Option<ExitCode> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref()? != scope::ENTRY {
        return None;
    }
    if args.next().is_some() {
        return Some(ExitCode::FAILURE);
    }
    let code = match execute_worker() {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    };
    Some(code)
}

fn execute_worker() -> Result<()> {
    let (stream, _lock) = scope::inherited().map_err(|_| failed())?;
    let watchdog = stream.try_clone().map_err(|_| failed())?;
    let cancellation = AtomicBool::new(false);
    let (mut channel, request, phase) = Channel::accept(stream, &cancellation)?;
    scope::watchdog(watchdog, channel.deadline()).map_err(|_| failed())?;
    match phase {
        WorkerPhase::Generation => engine::generate(&mut channel, request),
        WorkerPhase::Verification => engine::verify(&mut channel, request),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ix_trace_rs::trace;
    use uuid::Uuid;

    use super::*;
    use crate::enrollment::EnrollmentRoute;
    use crate::keys::KeyType;

    fn synthetic() -> Secret {
        let mut secret = Secret::new();
        for ch in "ephemeral-worker-contract-entry".chars() {
            assert!(secret.push(ch));
        }
        secret
    }

    fn software_request(deadline: Instant) -> (EnrollmentPlan, Request) {
        let mut route = EnrollmentRoute::new(SignerMode::Software);
        route.key_type = Some(KeyType::Mldsa44Ed25519);
        let plan = route.plan("worker-contract").unwrap();
        let request = Request {
            attempt: Uuid::new_v4(),
            scope: Uuid::new_v4(),
            choice: *plan.keys().primary(),
            deadline,
        };
        (plan, request)
    }

    fn fixture() -> (QualifiedWorker, Request) {
        let executable = std::env::var_os("SIGNET_REGISTRATION_TEST_IMAGE")
            .expect("provide the freshly linked Signet executable");
        let (plan, request) = software_request(Instant::now() + Duration::from_secs(20));
        let package = Package {
            executable: executable.into(),
            selected: PathBuf::new(),
            root: PathBuf::new(),
        };
        (QualifiedWorker { package, plan }, request)
    }

    #[test]
    #[trace("FR-007-AC-28", "NFR-001-AC-3")]
    fn prompt_expiry_rejects_a_late_credential() {
        use std::io::{ErrorKind, Read};

        let deadline = Instant::now() + Duration::from_millis(200);
        let (_, request) = software_request(deadline);
        let cancelled = AtomicBool::new(false);
        let (stream, mut peer) = UnixStream::pair().unwrap();
        let mut channel = Channel::new(
            stream,
            request,
            WorkerPhase::Generation,
            deadline,
            &cancelled,
        )
        .unwrap();
        let expired = collect_secret(
            &mut channel,
            &mut |event, supplied_deadline| {
                assert_eq!(event, Event::RequestPassphrase);
                assert_eq!(supplied_deadline, deadline);
                std::thread::sleep(
                    deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(5),
                );
                Reply::Secret(synthetic())
            },
            Event::RequestPassphrase,
        );
        assert!(matches!(expired, Err(error) if error.code == ErrorCode::Timeout));
        peer.set_nonblocking(true).unwrap();
        assert!(matches!(peer.read(&mut [0]), Err(error) if error.kind() == ErrorKind::WouldBlock));
        let expired = continue_after(
            &channel,
            &mut |_, _| panic!("an expired attempt must not prompt again"),
            Event::ProviderCallStarted,
        );
        assert!(matches!(expired, Err(error) if error.code == ErrorCode::Timeout));
    }

    #[test]
    #[ignore = "requires a freshly built registration-worker Signet executable"]
    #[trace("FR-007-AC-28", "NFR-001-AC-3")]
    fn expired_prompt_reaps_the_actual_worker() {
        let (worker, mut request) = fixture();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("scope");
        let file = File::create_new(&path).unwrap();
        assert!(scope::lock(&file));
        let cancelled = AtomicBool::new(false);
        let deadline = Instant::now() + Duration::from_millis(500);
        request.deadline = deadline;
        let context = Launch {
            worker: &worker,
            request,
            scope_lock: &file,
            deadline,
            cancelled: &cancelled,
        };
        let mut bindings = Vec::new();
        let (mut channel, child) = context
            .start(WorkerPhase::Generation, &mut |binding| {
                bindings.push(binding);
                Ok(())
            })
            .unwrap();
        let expired = collect_pair(&mut channel, &mut |event, supplied_deadline| {
            assert_eq!(event, Event::RequestPassphrase);
            assert_eq!(supplied_deadline, deadline);
            std::thread::sleep(
                deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(5),
            );
            Reply::Cancel
        });
        assert!(matches!(expired, Err(error) if error.code == ErrorCode::Timeout));
        drop(child);
        drop(channel);
        drop(file);
        let lease = File::open(&path).unwrap();
        let cleanup = Instant::now() + Duration::from_secs(2);
        while !crate::registration::scope_empty(&lease, &bindings) {
            assert!(Instant::now() < cleanup, "timed-out worker was not reaped");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    #[ignore = "requires a freshly built registration-worker Signet executable"]
    #[trace("FR-007-AC-27", "NFR-001-AC-4", "NFR-001-AC-5")]
    fn actual_workers_generate_and_verify_composite() {
        let (worker, request) = fixture();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("scope");
        let file = File::create_new(&path).unwrap();
        assert!(scope::lock(&file));
        let cancelled = AtomicBool::new(false);
        let deadline = request.deadline;
        let context = Launch {
            worker: &worker,
            request,
            scope_lock: &file,
            deadline,
            cancelled: &cancelled,
        };
        let mut bindings = Vec::new();
        let mut bind = |binding| {
            assert!(!crate::registration::scope_empty(
                &File::open(&path).unwrap(),
                &[]
            ));
            bindings.push(binding);
            Ok(())
        };
        let (mut channel, generator) = context.start(WorkerPhase::Generation, &mut bind).unwrap();
        let secret = collect_pair(&mut channel, &mut |event, supplied_deadline| {
            assert_eq!(supplied_deadline, deadline);
            match event {
                Event::RequestPassphrase | Event::ConfirmPassphrase => Reply::Secret(synthetic()),
                _ => panic!("unexpected worker prompt"),
            }
        })
        .unwrap();
        let candidate = channel.expect(Kind::Candidate).unwrap();
        generator.reap(&cancelled, deadline).unwrap();
        let mut candidate = candidate.as_slice();
        let private = string(&mut candidate).unwrap();
        let public = string(&mut candidate).unwrap();
        assert!(candidate.is_empty());
        engine::validate_envelope(private, public, KeyType::Mldsa44Ed25519).unwrap();
        let (mut channel, verifier) = context.start(WorkerPhase::Verification, &mut bind).unwrap();
        verify(&mut channel, secret, private, public).unwrap();
        verifier.reap(&cancelled, deadline).unwrap();
        drop(file);
        assert_eq!(bindings.len(), 2);
        assert_ne!(bindings[0].process_group, bindings[1].process_group);
        assert!(crate::registration::scope_empty(
            &File::open(&path).unwrap(),
            &bindings
        ));
        assert_eq!(
            directory.path().read_dir().unwrap().count(),
            1,
            "worker received no output path"
        );
    }

    #[test]
    #[ignore = "requires a freshly built registration-worker Signet executable"]
    #[trace("FR-007-AC-28", "NFR-001-AC-3")]
    fn actual_worker_aborts_on_lost_gate_and_broker() {
        let (worker, request) = fixture();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("scope");
        let file = File::create_new(&path).unwrap();
        assert!(scope::lock(&file));
        let cancelled = AtomicBool::new(false);
        let deadline = request.deadline;
        let (broker, peer) = UnixStream::pair().unwrap();
        let gated =
            ChildGroup::spawn(&mut Command::new(&worker.package.executable), peer, &file).unwrap();
        drop(broker);
        assert!(gated
            .reap(&cancelled, Instant::now() + Duration::from_secs(2))
            .is_err());

        let context = Launch {
            worker: &worker,
            request,
            scope_lock: &file,
            deadline,
            cancelled: &cancelled,
        };
        let mut bindings = Vec::new();
        let (mut channel, released) = context
            .start(WorkerPhase::Generation, &mut |binding| {
                bindings.push(binding);
                Ok(())
            })
            .unwrap();
        channel.expect_empty(Kind::Passphrase).unwrap();
        drop(channel);
        assert!(released
            .reap(&cancelled, Instant::now() + Duration::from_secs(2))
            .is_err());
        drop(file);
        assert!(crate::registration::scope_empty(
            &File::open(&path).unwrap(),
            &bindings
        ));
    }
}
