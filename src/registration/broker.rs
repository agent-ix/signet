// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use std::fs::File;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use ix_trace_rs::implements;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::protocol::{self, put_string, string, Channel, Kind};
use super::scope::{self, ChildGroup};
use super::{
    engine, failed, Event, QualifiedWorker, Reply, Request, ScopeBinding, Secret, Unavailable,
    VerifiedCandidate, WorkerPhase,
};
use crate::enrollment::EnrollmentPlan;
use crate::keys::SignerMode;
use crate::openssh::OpenSsh;
use crate::{Error, ErrorCode, ErrorLayer, Result};

pub(super) struct Package {
    executable: PathBuf,
    selected: PathBuf,
    root: PathBuf,
}

impl Package {
    pub(super) const fn provenance(&self) -> &'static str {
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

#[implements("FR-007-AC-26", "NFR-001-AC-2")]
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

#[implements("NFR-001-AC-2", "NFR-001-AC-3")]
pub(super) fn run(
    worker: &QualifiedWorker,
    request: Request,
    scope_lock: &File,
    mut bind: impl FnMut(ScopeBinding) -> Result<()>,
    mut interact: impl FnMut(Event) -> Reply,
    cancelled: &AtomicBool,
) -> Result<VerifiedCandidate> {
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
    let deadline = Instant::now()
        .checked_add(request.timeout)
        .ok_or_else(protocol::timeout)?;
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
    drop(channel);
    let mut fields = candidate.as_slice();
    let private = string(&mut fields).ok_or_else(failed)?;
    let public = string(&mut fields)
        .filter(|_| fields.is_empty())
        .ok_or_else(failed)?;
    engine::validate_envelope(private, public, request.choice.key_type())?;
    continue_after(&mut interact, Event::Checking)?;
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
        use std::sync::atomic::Ordering;

        if self.cancelled.load(Ordering::Acquire) {
            return Err(protocol::cancelled());
        }
        if Instant::now() >= self.deadline {
            return Err(protocol::timeout());
        }
        let (local, peer) = UnixStream::pair().map_err(|_| failed())?;
        let child = ChildGroup::spawn(
            &mut Command::new(&self.worker.package.executable),
            peer,
            self.scope_lock,
        )
        .map_err(|_| failed())?;
        let mut channel = Channel::new(local, self.request, phase, self.deadline, self.cancelled)?;
        bind(ScopeBinding {
            scope: self.request.scope,
            phase,
            process_group: child.id(),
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
    interact: &mut impl FnMut(Event) -> Reply,
) -> Result<Secret> {
    channel.expect_empty(Kind::Passphrase)?;
    let first = collect_secret(channel, interact, Event::RequestPassphrase)?;
    channel.expect_empty(Kind::Confirm)?;
    let second = secret_reply(interact(Event::ConfirmPassphrase))?;
    if !first.matches(&second) {
        return Err(failed());
    }
    channel.send(Kind::Secret, second.wire())?;
    Ok(first)
}

fn collect_secret(
    channel: &mut Channel<'_>,
    interact: &mut impl FnMut(Event) -> Reply,
    event: Event,
) -> Result<Secret> {
    let value = secret_reply(interact(event))?;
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

fn continue_after(interact: &mut impl FnMut(Event) -> Reply, event: Event) -> Result<()> {
    match interact(event) {
        Reply::Continue => Ok(()),
        Reply::Cancel => Err(protocol::cancelled()),
        Reply::Secret(_) => Err(failed()),
    }
}

fn provider(
    channel: &mut Channel<'_>,
    interact: &mut impl FnMut(Event) -> Reply,
) -> Result<Zeroizing<Vec<u8>>> {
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
    continue_after(interact, Event::ProviderComplete)?;
    channel.send(Kind::Continue, &[])?;
    channel.expect(Kind::Candidate)
}

fn begin_provider(
    channel: &mut Channel<'_>,
    interact: &mut impl FnMut(Event) -> Reply,
) -> Result<()> {
    channel.expect_empty(Kind::ProviderStarted)?;
    continue_after(interact, Event::ProviderCallStarted)?;
    channel.send(Kind::Continue, &[])
}

fn verify(channel: &mut Channel<'_>, secret: Secret, private: &[u8], public: &[u8]) -> Result<()> {
    let mut proof = Zeroizing::new(Vec::with_capacity(
        12 + secret.wire().len() + private.len() + public.len(),
    ));
    put_string(&mut proof, secret.wire())?;
    put_string(&mut proof, private)?;
    put_string(&mut proof, public)?;
    drop(secret);
    channel.send(Kind::Verify, &proof)?;
    drop(proof);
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
