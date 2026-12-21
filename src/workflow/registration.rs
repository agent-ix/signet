// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Integrated enrollment owns a separate checkpoint and never opens a legacy
//! session. Only the TUI can start an integrated attempt.
use std::{
    fs::File,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

use ix_trace_rs::implements;
use uuid::Uuid;

use super::{guards, provenance};
use crate::{
    enrollment::{EnrolledKey, Enrollment, EnrollmentPlan, KeyRequest, PublicKey},
    identity::{ImportedIdentity, LocalPolicy, NativeImport},
    keys::{KeyChoice, SignerMode},
    openssh::OpenSsh,
    registration::{self, Event, QualifiedWorker, Reply, Request, VerifiedCandidate},
    session::{integrated::Dir, EnrollStep, NativeReference, OperatorAction, PublicationIntent},
    statement::{decode, digest, NAMESPACES},
    Error, ErrorCode, ErrorLayer, Result,
};

mod record;

use record::{
    public_facts, role_name, Attempt, Observed, Profile, Publication, Record, Seal, Step, KEY,
    PUBLIC, RECORD, SEAL, VERSION,
};

const ROOT: &str = "integrated-registration";
const PREFIX: &str = "integrated-";
const SESSION: ErrorLayer = ErrorLayer::Session;

#[implements("FR-004-AC-29")]
fn current_namespaces_digest() -> String {
    digest(NAMESPACES.join(",").as_bytes())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Phase {
    Unstarted,
    Stopping,
    Recovery,
    ReadyToPublish,
    Publishing,
    Published,
    Archived,
}

#[derive(Clone, Debug)]
pub(crate) struct RegistrationSummary {
    pub(crate) id: Uuid,
    pub(crate) plan: EnrollmentPlan,
    pub(crate) destination: PathBuf,
    pub(crate) recorded: Vec<PublicKey>,
    pub(crate) phase: Phase,
    pub(crate) publication: Option<PublicationObservation>,
}

pub(crate) struct Registration {
    directory: Dir,
    path: PathBuf,
    record: Record,
    checkpoint_digest: String,
    usable: bool,
}

fn invalid() -> Error {
    Error::new(
        ErrorCode::Invalid,
        SESSION,
        "invalid integrated registration record",
    )
}

fn artifact(message: &'static str) -> Error {
    Error::new(ErrorCode::Artifact, SESSION, message)
}

fn interrupted(message: &'static str) -> Error {
    Error::new(ErrorCode::Interrupted, SESSION, message)
}

fn qualify(tool: &OpenSsh, plan: &EnrollmentPlan) -> Result<QualifiedWorker> {
    let worker = registration::qualify(tool, plan)
        .map_err(|why| Error::new(ErrorCode::Unqualified, ErrorLayer::Tool, why.to_string()))?;
    for choice in plan.keys().iter() {
        tool.signer_capability(choice.key_type(), choice.mode())?;
    }
    Ok(worker)
}

#[implements("FR-005-AC-13", "FR-007-AC-26")]
pub(crate) fn check_plan(
    tool: &OpenSsh,
    plan: &EnrollmentPlan,
    policy: &LocalPolicy,
) -> Result<PathBuf> {
    qualify(tool, plan)?;
    let path = destination(policy.directory())?;
    fresh(&path)?;
    Ok(path)
}

/// Make missing policy descendants part of the same absolute, normalized
/// path as the nearest existing parent. Refuse a symlink at the destination.
fn destination(path: &Path) -> Result<PathBuf> {
    let absolute = std::path::absolute(path).map_err(Error::io_at(ErrorLayer::Policy))?;
    let mut existing = absolute.as_path();
    let mut suffix = Vec::new();
    let io = Error::io_at(ErrorLayer::Policy);
    loop {
        match std::fs::symlink_metadata(existing) {
            Ok(metadata) if !metadata.is_dir() => {
                return Err(Error::new(
                    ErrorCode::Artifact,
                    ErrorLayer::Policy,
                    "policy path contains a link or a nondirectory",
                ));
            }
            Ok(_) => {
                let mut resolved = existing.canonicalize().map_err(&io)?;
                resolved.extend(suffix.iter().rev());
                return Ok(resolved);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                suffix.push(existing.file_name().ok_or_else(invalid)?);
                existing = existing.parent().ok_or_else(invalid)?;
            }
            Err(error) => return Err(io(error)),
        }
    }
}

fn fresh(path: &Path) -> Result<()> {
    Dir::open(path, ErrorLayer::Policy)?;
    guards::require_fresh(&LocalPolicy::new(path))
}

fn encode<T: serde::Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(Error::json_at(SESSION))
}

fn root(home: &Path) -> Result<Option<(PathBuf, Dir)>> {
    match std::fs::symlink_metadata(home.join(ROOT)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Error::io_at(SESSION)(error)),
        Ok(_) => {}
    }
    let Some(home_dir) = Dir::open(home, SESSION)? else {
        return Ok(None);
    };
    let Some(root) = home_dir.child(ROOT)? else {
        return Ok(None);
    };
    let home = home.canonicalize().map_err(Error::io_at(SESSION))?;
    Ok(Some((home.join(ROOT), root)))
}

fn session_name(id: Uuid) -> String {
    format!("{PREFIX}{id}")
}

#[implements("FR-004-AC-27", "FR-007-AC-26")]
pub(crate) fn list(home: &Path) -> Result<Vec<(Uuid, Result<RegistrationSummary>)>> {
    let Some((path, root)) = root(home)? else {
        return Ok(Vec::new());
    };
    let mut summaries = Vec::new();
    for name in root.names()? {
        let Some(id) = name
            .strip_prefix(PREFIX)
            .and_then(|s| Uuid::parse_str(s).ok())
        else {
            continue;
        };
        if name != session_name(id) {
            continue;
        }
        match Registration::load(&path, &root, id) {
            Ok(session) if session.phase() == Phase::Archived => {}
            Ok(session) => summaries.push((id, session.summary())),
            Err(error) => summaries.push((id, Err(error))),
        }
    }
    summaries.sort_by_key(|(id, _)| *id);
    Ok(summaries)
}

impl Registration {
    #[implements("FR-004-AC-27", "FR-005-AC-13", "FR-007-AC-26")]
    pub(crate) fn create(
        home: &Path,
        tool: &OpenSsh,
        plan: &EnrollmentPlan,
        policy: &LocalPolicy,
        native: Option<&NativeImport<'_>>,
    ) -> Result<Self> {
        let worker = qualify(tool, plan)?;
        let destination = destination(policy.directory())?;
        if destination != policy.directory() {
            return Err(artifact(
                "registration policy destination changed after review",
            ));
        }
        fresh(&destination)?;
        let native_mode = plan.keys().primary().mode() == SignerMode::MacosNative;
        if native_mode != native.is_some() {
            return Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Request,
                "a native key requires all exact identity fields",
            ));
        }
        let native = native
            .map(|import| {
                let parts = ImportedIdentity::observe(tool, import)?.into_parts();
                Ok::<_, Error>(NativeReference {
                    handle: parts.handle,
                    public_key: parts.public_key,
                    identity_reference: import.identity_reference.to_owned(),
                    fingerprint: import.expected_fingerprint.to_owned(),
                })
            })
            .transpose()?;
        let record = Record {
            version: VERSION,
            profile: Profile::IntegratedRegistration,
            id: Uuid::new_v4(),
            principal: plan.principal().to_owned(),
            destination,
            tool: provenance(tool, native_mode),
            worker: worker.provenance().to_owned(),
            native,
            steps: plan
                .keys()
                .iter()
                .map(|choice| Step {
                    choice: KeyRequest {
                        role: choice.role(),
                        mode: choice.mode(),
                        key_type: Some(choice.key_type()),
                        declared_class: choice.declared_class(),
                    },
                    attempt: None,
                    observed: None,
                })
                .collect(),
            publication: None,
            archived: false,
        };
        let home_dir = Dir::provision(home, SESSION)?;
        let parent = match home_dir.child(ROOT)? {
            Some(root) => root,
            None => match home_dir.create_child(ROOT) {
                Ok(root) => root,
                Err(error) => home_dir.child(ROOT)?.ok_or(error)?,
            },
        };
        let name = session_name(record.id);
        let path = home
            .canonicalize()
            .map_err(Error::io_at(SESSION))?
            .join(ROOT)
            .join(&name);
        // Publish the session entry only once its initial checkpoint is complete.
        let staged = format!(".registration-{}", record.id);
        let directory = parent.create_child(&staged)?;
        directory.lock()?;
        record.validate(record.id)?;
        let bytes = encode(&record)?;
        directory.atomic_file(RECORD, &bytes, false)?;
        parent.commit_new(&staged, &name)?;
        Ok(Self {
            directory,
            path,
            record,
            checkpoint_digest: digest(&bytes),
            usable: true,
        })
    }

    #[implements("FR-004-AC-27")]
    pub(crate) fn open(home: &Path, id: Uuid) -> Result<Self> {
        let (path, directory) =
            root(home)?.ok_or_else(|| artifact("registration root is missing"))?;
        Self::load(&path, &directory, id)
    }

    fn load(root: &Path, parent: &Dir, id: Uuid) -> Result<Self> {
        let name = session_name(id);
        let directory = parent
            .child(&name)?
            .ok_or_else(|| artifact("registration session is missing"))?;
        directory.lock()?;
        let bytes = directory.read(RECORD)?.ok_or_else(invalid)?;
        let record: Record = decode(&bytes, SESSION)?;
        record.validate(id)?;
        Ok(Self {
            directory,
            path: root.join(name),
            record,
            checkpoint_digest: digest(&bytes),
            usable: true,
        })
    }

    fn usable(&self) -> Result<()> {
        if !self.usable {
            return Err(interrupted(
                "checkpoint outcome is uncertain; reopen registration",
            ));
        }
        let named = Dir::open(&self.path, SESSION)?
            .ok_or_else(|| artifact("registration directory is missing"))?;
        if named.identity()? != self.directory.identity()? {
            return Err(artifact("registration directory changed"));
        }
        Ok(())
    }

    fn save(&mut self, record: Record) -> Result<()> {
        self.usable()?;
        let previous = self.directory.read(RECORD)?.ok_or_else(invalid)?;
        if digest(&previous) != self.checkpoint_digest {
            return Err(artifact("registration checkpoint changed"));
        }
        record.validate(self.record.id)?;
        let bytes = encode(&record)?;
        self.usable = false;
        self.directory.atomic_file(RECORD, &bytes, true)?;
        self.usable = true;
        self.record = record;
        self.checkpoint_digest = digest(&bytes);
        Ok(())
    }

    fn phase(&self) -> Phase {
        if self.record.archived {
            return Phase::Archived;
        }
        if let Some(index) = self.record.current() {
            return match &self.record.steps[index].attempt {
                None => Phase::Unstarted,
                Some(attempt) if !attempt.stopped => Phase::Stopping,
                Some(_) => Phase::Recovery,
            };
        }
        match &self.record.publication {
            None => Phase::ReadyToPublish,
            Some(publish) if publish.complete => Phase::Published,
            Some(_) => Phase::Publishing,
        }
    }

    #[implements("FR-004-AC-29", "FR-007-AC-26")]
    pub(crate) fn summary(&self) -> Result<RegistrationSummary> {
        self.usable()?;
        let plan = self.record.plan()?;
        let mut phase = self.phase();
        let mut keys = Vec::new();
        for key in self.recorded_keys(&plan) {
            match key {
                Ok(key) => keys.push(key),
                Err(_) if matches!(phase, Phase::Stopping | Phase::Archived) => break,
                Err(_) => {
                    phase = Phase::Recovery;
                    break;
                }
            }
        }
        let recorded = keys.iter().map(|key| key.public.clone()).collect();
        let publication = if matches!(phase, Phase::Publishing | Phase::Published) {
            let enrollment = Enrollment::new(plan.principal(), keys)?;
            match self.observe_policy(&enrollment) {
                Ok(facts) => Some(facts),
                Err(_) => {
                    phase = Phase::Recovery;
                    None
                }
            }
        } else {
            None
        };
        let phase =
            if phase == Phase::Published && publication.is_some_and(|facts| !facts.complete()) {
                Phase::Publishing
            } else {
                phase
            };
        Ok(RegistrationSummary {
            id: self.record.id,
            plan,
            destination: self.record.destination.clone(),
            recorded,
            phase,
            publication,
        })
    }

    fn worker(&self, tool: &OpenSsh, plan: &EnrollmentPlan) -> Result<QualifiedWorker> {
        let worker = qualify(tool, plan)?;
        if worker.provenance() != self.record.worker || !super::same_tool(&self.record.tool, tool) {
            return Err(Error::new(
                ErrorCode::Unqualified,
                ErrorLayer::Tool,
                "selected installation differs from the registration profile",
            ));
        }
        Ok(worker)
    }

    #[implements("FR-004-AC-28", "NFR-001-AC-4", "NFR-001-AC-5")]
    pub(crate) fn step(
        &mut self,
        tool: &OpenSsh,
        interact: impl FnMut(Event, Instant) -> Reply,
        cancelled: &AtomicBool,
    ) -> Result<()> {
        self.usable()?;
        if self.phase() != Phase::Unstarted {
            return Err(interrupted("registration has no unstarted role"));
        }
        let plan = self.record.plan()?;
        let prior = self.keys(&plan)?.len();
        let choice = *plan.keys().iter().nth(prior).ok_or_else(invalid)?;
        if Some(prior) != self.record.current() {
            return Err(invalid());
        }
        self.fresh_destination()?;
        let worker = self.worker(tool, &plan)?;
        if cancelled.load(Ordering::Relaxed) {
            return Err(Error::new(
                ErrorCode::Cancelled,
                SESSION,
                "registration cancelled",
            ));
        }
        if choice.mode() == SignerMode::MacosNative {
            return self.import(tool, prior, choice);
        }
        let deadline = tool.attempt_deadline(None)?;
        self.generate(&worker, prior, choice, deadline, interact, cancelled)
    }

    fn fresh_destination(&self) -> Result<()> {
        if destination(&self.record.destination)? != self.record.destination {
            return Err(artifact("registration policy destination changed"));
        }
        fresh(&self.record.destination)
    }

    #[implements("FR-004-AC-29", "FR-005-AC-14")]
    fn import(&mut self, tool: &OpenSsh, index: usize, choice: KeyChoice) -> Result<()> {
        let reference = self.record.native.as_ref().ok_or_else(invalid)?;
        let parts = ImportedIdentity::observe(
            tool,
            &NativeImport {
                handle: &reference.handle,
                public_key: &reference.public_key,
                identity_reference: &reference.identity_reference,
                expected_fingerprint: &reference.fingerprint,
            },
        )?
        .into_parts();
        if parts.handle != reference.handle || parts.public_key != reference.public_key {
            return Err(artifact("native identity paths changed"));
        }
        let planned = EnrollStep {
            role: choice.role(),
            key_type: choice.key_type(),
            mode: choice.mode(),
            declared_class: choice.declared_class(),
            import: Some(reference.clone()),
            operator_action: OperatorAction::Unknown,
            identity: None,
        };
        let found = guards::observe_key(tool, &self.record.principal, &planned, parts)?;
        let mut next = self.record.clone();
        next.steps[index].observed = Some(Observed::Native(Box::new(found)));
        self.save(next)
    }

    #[implements("FR-004-AC-28", "FR-004-AC-29", "NFR-001-AC-3")]
    fn generate(
        &mut self,
        worker: &QualifiedWorker,
        index: usize,
        choice: KeyChoice,
        deadline: Instant,
        interact: impl FnMut(Event, Instant) -> Reply,
        cancelled: &AtomicBool,
    ) -> Result<()> {
        let id = Uuid::new_v4();
        let scope = Uuid::new_v4();
        let name = format!("scope-{scope}");
        self.directory.atomic_file(&name, &[], false)?;
        let lease = self.directory.file(&name)?.ok_or_else(invalid)?;
        let mut next = self.record.clone();
        next.steps[index].attempt = Some(Attempt {
            id,
            scope,
            lease: self.directory.file_identity(&lease)?,
            bindings: Vec::new(),
            stopped: false,
            failure: None,
            allowed_namespaces_digest: Some(current_namespaces_digest()),
        });
        self.save(next)?;
        let request = Request {
            attempt: id,
            scope,
            choice,
            deadline,
        };
        let result = worker.run(
            request,
            &lease,
            |binding| {
                let mut next = self.record.clone();
                let attempt = next.steps[index].attempt.as_mut().ok_or_else(invalid)?;
                attempt.validate_binding(attempt.bindings.len(), &binding)?;
                attempt.bindings.push(binding);
                self.save(next)
            },
            interact,
            cancelled,
        );
        drop(lease);
        // Re-open independently: the worker also owns a copy of the launch lease.
        if let Err(stop) = self.stop(index, result.as_ref().err().map(|error| error.code)) {
            return Err(match result {
                Err(failure) if stop.code == ErrorCode::Interrupted => failure,
                _ => stop,
            });
        }
        let candidate = result?;
        self.seal(index, choice, &candidate)?;
        self.reconcile_role(index, choice)
    }

    fn scope_file(&self, attempt: &Attempt) -> Result<File> {
        let lease = self
            .directory
            .file(&attempt.lease_name())?
            .ok_or_else(|| artifact("worker scope lease is missing"))?;
        if self.directory.file_identity(&lease)? != attempt.lease {
            return Err(artifact("worker scope lease was replaced"));
        }
        Ok(lease)
    }

    #[implements("FR-004-AC-28")]
    fn stop(&mut self, index: usize, failure: Option<ErrorCode>) -> Result<()> {
        let mut next = self.record.clone();
        let attempt = next.steps[index].attempt.as_mut().ok_or_else(invalid)?;
        if attempt.stopped {
            return Ok(());
        }
        let file = self.scope_file(attempt)?;
        let stopped = registration::scope_empty(&file, &attempt.bindings);
        let report = failure.filter(|code| stopped || *code != ErrorCode::Interrupted);
        let failure_changed = attempt.failure.is_none() && report.is_some();
        if stopped || failure_changed {
            if let Some(code) = report {
                attempt
                    .failure
                    .get_or_insert_with(|| code.as_str().to_owned());
            }
            attempt.stopped = stopped;
            self.save(next)?;
        }
        if !stopped {
            return Err(interrupted(
                "registration is waiting for verified process cessation",
            ));
        }
        Ok(())
    }

    #[implements("FR-004-AC-29", "NFR-001-AC-5")]
    fn seal(&self, index: usize, choice: KeyChoice, candidate: &VerifiedCandidate) -> Result<()> {
        self.usable()?;
        let attempt = self.record.steps[index]
            .attempt
            .as_ref()
            .ok_or_else(invalid)?;
        if !attempt.stopped
            || attempt.bindings.len() != 2
            || candidate.attempt() != attempt.id
            || candidate.role() != choice.role()
            || candidate.key_type() != choice.key_type()
            || candidate.provenance() != self.record.worker
        {
            return Err(artifact("verified candidate differs from the armed role"));
        }
        let private = candidate.private_key();
        let public = candidate.public_key();
        let seal = Seal {
            session: self.record.id,
            operation: attempt.id,
            scope: attempt.scope,
            worker: self.record.worker.clone(),
            private_digest: digest(private),
            public_digest: digest(public),
            public: public_facts(&self.record.principal, choice, public)?,
        };
        self.commit_seal(choice, &seal, private, public)
    }

    fn commit_seal(
        &self,
        choice: KeyChoice,
        seal: &Seal,
        private: &[u8],
        public: &[u8],
    ) -> Result<()> {
        let staged = format!(".role-{}", seal.operation);
        let role = self.directory.create_child(&staged)?;
        role.new_file(KEY, private)?;
        role.new_file(PUBLIC, public)?;
        role.new_file(SEAL, &encode(seal)?)?;
        role.sync()?;
        self.directory.commit_new(&staged, role_name(choice.role()))
    }

    #[implements("FR-004-AC-29")]
    fn sealed_key(&self, index: usize, choice: KeyChoice) -> Result<Option<(EnrolledKey, String)>> {
        let Some(role) = self.directory.child(role_name(choice.role()))? else {
            return Ok(None);
        };
        let step = &self.record.steps[index];
        let attempt = step.attempt.as_ref().ok_or_else(invalid)?;
        if !attempt.stopped || attempt.bindings.len() != 2 {
            return Err(interrupted(
                "role seal has no completed worker and verifier scope",
            ));
        }
        let incomplete = || artifact("sealed role is missing a required file");
        let encoded = role.read(SEAL)?.ok_or_else(incomplete)?;
        let seal_digest = digest(&encoded);
        let recorded = match &step.observed {
            Some(Observed::Generated { seal_digest: saved }) if saved == &seal_digest => true,
            Some(_) => return Err(artifact("recorded role seal changed")),
            None if attempt.allowed_namespaces_digest.as_deref()
                == Some(current_namespaces_digest().as_str()) => false,
            None => return Err(artifact(
                "registration attempt has no matching namespace binding; archive and start a new registration",
            )),
        };
        let private = role.read(KEY)?.ok_or_else(incomplete)?;
        let public = role.read(PUBLIC)?.ok_or_else(incomplete)?;
        let seal: Seal = decode(&encoded, SESSION)?;
        let path = self.path.join(role_name(choice.role()));
        let key = seal.read_key(
            &self.record,
            choice,
            attempt,
            &path,
            &private,
            &public,
            recorded,
        )?;
        Ok(Some((key, seal_digest)))
    }

    fn reconcile_role(&mut self, index: usize, choice: KeyChoice) -> Result<()> {
        let (_, seal_digest) = self.sealed_key(index, choice)?.ok_or_else(|| {
            artifact("registration has no sealed role; archive and start a new registration")
        })?;
        let mut next = self.record.clone();
        next.steps[index].observed = Some(Observed::Generated { seal_digest });
        self.save(next)
    }

    fn keys(&self, plan: &EnrollmentPlan) -> Result<Vec<EnrolledKey>> {
        self.recorded_keys(plan).collect()
    }

    #[implements("FR-004-AC-29", "FR-015-AC-6")]
    fn recorded_keys<'a>(
        &'a self,
        plan: &'a EnrollmentPlan,
    ) -> impl Iterator<Item = Result<EnrolledKey>> + 'a {
        plan.keys()
            .iter()
            .zip(&self.record.steps)
            .enumerate()
            .map_while(|(index, (choice, step))| Some((index, *choice, step.observed.as_ref()?)))
            .map(move |(index, choice, observed)| match observed {
                Observed::Generated { .. } => self
                    .sealed_key(index, choice)?
                    .map(|(key, _)| key)
                    .ok_or_else(|| artifact("recorded role seal is missing")),
                Observed::Native(found) => {
                    let reference = self.record.native.as_ref().ok_or_else(invalid)?;
                    let key = &found.key;
                    if key.public.role != choice.role()
                        || key.public.key_type != choice.key_type()
                        || key.public.mode != choice.mode()
                        || key.public.declared_class != choice.declared_class()
                        || key.handle != reference.handle
                        || key.public_key != reference.public_key
                        || key.public.fingerprint != reference.fingerprint
                        || key.native_identity.as_ref() != Some(&reference.identity_reference)
                    {
                        return Err(artifact("recorded native identity differs from the plan"));
                    }
                    let metadata = std::fs::symlink_metadata(&key.public_key)
                        .map_err(Error::io_at(ErrorLayer::Identity))?;
                    if !metadata.is_file() {
                        return Err(artifact("native public file changed type"));
                    }
                    let bytes =
                        crate::session::read_bounded(&key.public_key, ErrorLayer::Identity)?;
                    if digest(&bytes) != found.public_key_digest
                        || !crate::identity::matches_signer_line(
                            &crate::identity::signer_line(&self.record.principal, &key.public_key)?,
                            &key.public.allowed_signers_line,
                        )
                    {
                        return Err(artifact("native public key changed"));
                    }
                    Ok(key.clone())
                }
            })
    }

    fn enrollment(&self) -> Result<Enrollment> {
        if self.record.current().is_some() {
            return Err(interrupted("record every role before publication"));
        }
        let plan = self.record.plan()?;
        Enrollment::new(&self.record.principal, self.keys(&plan)?)
    }

    #[implements("FR-004-AC-28", "FR-004-AC-29", "FR-004-AC-30")]
    pub(crate) fn reconcile(&mut self, tool: &OpenSsh) -> Result<()> {
        self.usable()?;
        if self.record.tool.keygen != tool.path() {
            return Err(Error::new(
                ErrorCode::Unqualified,
                ErrorLayer::Tool,
                "selected OpenSSH differs from recorded registration",
            ));
        }
        match self.phase() {
            Phase::Stopping | Phase::Recovery => {
                let plan = self.record.plan()?;
                let index = self.record.current().ok_or_else(invalid)?;
                let choice = *plan.keys().iter().nth(index).ok_or_else(invalid)?;
                self.stop(index, Some(ErrorCode::Interrupted))?;
                self.keys(&plan)?;
                self.reconcile_role(index, choice)
            }
            Phase::Publishing => {
                let enrollment = self.enrollment()?;
                if self.observe_policy(&enrollment)?.complete() {
                    self.complete_publication()?;
                }
                Ok(())
            }
            Phase::Archived => Err(interrupted("registration is archived")),
            Phase::Published => self.observe_policy(&self.enrollment()?).map(|_| ()),
            _ => self.keys(&self.record.plan()?).map(|_| ()),
        }
    }

    #[implements("FR-004-AC-14", "FR-004-AC-19", "FR-004-AC-30", "FR-015-AC-6")]
    pub(crate) fn publish(&mut self, tool: &OpenSsh) -> Result<Enrollment> {
        self.usable()?;
        if !matches!(
            self.phase(),
            Phase::ReadyToPublish | Phase::Publishing | Phase::Published
        ) {
            return Err(interrupted("registration is not ready to publish"));
        }
        if !super::same_tool(&self.record.tool, tool) {
            return Err(Error::new(
                ErrorCode::Unavailable,
                ErrorLayer::Tool,
                "selected tool differs from registration provenance",
            ));
        }
        let enrollment = self.enrollment()?;
        crate::identity::check_identity(&enrollment, tool)?;
        let fresh = self.record.publication.is_none();
        let directory = if fresh {
            self.fresh_destination()?;
            Dir::provision(&self.record.destination, ErrorLayer::Policy)?
        } else {
            self.policy_directory()?
        };
        let _lock = directory.policy_lock()?;
        if fresh {
            self.fresh_destination()?;
            if self.policy_directory()?.identity()? != directory.identity()? {
                return Err(artifact("registration policy directory changed"));
            }
            let mut next = self.record.clone();
            next.publication = Some(Publication {
                intent: PublicationIntent {
                    directory: self.record.destination.clone(),
                    allowed_signers_digest: enrollment.allowed_signers_digest().to_owned(),
                },
                destination: directory.identity()?,
                enrollment_digest: digest(&encode(&enrollment)?),
                complete: false,
            });
            self.save(next)?;
        }
        self.publish_files(&enrollment, &directory)?;
        self.complete_publication()?;
        Ok(enrollment)
    }

    fn publish_files(&self, enrollment: &Enrollment, directory: &Dir) -> Result<()> {
        let expected = self.policy_files(enrollment, directory)?;
        let observed = observation(directory, &expected);
        if observed.conflicts() {
            return Err(artifact(
                "registration destination contains a conflicting policy file",
            ));
        }
        for ((name, bytes), state) in expected
            .iter()
            .zip([observed.allowed_signers, observed.enrollment])
        {
            if state == PolicyFile::Missing {
                directory.atomic_file(name, bytes, false)?;
            }
        }
        if !observation(directory, &self.policy_files(enrollment, directory)?).complete() {
            return Err(artifact(
                "registration destination could not be observed exactly",
            ));
        }
        Ok(())
    }

    fn policy_directory(&self) -> Result<Dir> {
        if destination(&self.record.destination)? != self.record.destination {
            return Err(artifact("registration policy destination changed"));
        }
        Dir::open(&self.record.destination, ErrorLayer::Policy)?
            .ok_or_else(|| artifact("registration policy directory is missing"))
    }

    fn observe_policy(&self, enrollment: &Enrollment) -> Result<PublicationObservation> {
        let directory = self.policy_directory()?;
        let _lock = directory.existing_policy_lock()?;
        Ok(observation(
            &directory,
            &self.policy_files(enrollment, &directory)?,
        ))
    }

    #[implements("FR-004-AC-30")]
    fn policy_files(&self, enrollment: &Enrollment, directory: &Dir) -> Result<PolicyFiles> {
        let intent = self.record.publication.as_ref().ok_or_else(invalid)?;
        if intent.intent.allowed_signers_digest != enrollment.allowed_signers_digest()
            || intent.enrollment_digest != digest(&encode(enrollment)?)
            || intent.destination != directory.identity()?
            || intent.destination != self.policy_directory()?.identity()?
        {
            return Err(artifact(
                "publication differs from its original destination or identities",
            ));
        }
        if directory.file("trusted-signer.json")?.is_some() {
            return Err(artifact(
                "registration destination contains a verifier policy",
            ));
        }
        LocalPolicy::enrollment_files(enrollment)
    }

    fn complete_publication(&mut self) -> Result<()> {
        let mut next = self.record.clone();
        next.publication.as_mut().ok_or_else(invalid)?.complete = true;
        self.save(next)
    }

    #[implements("FR-004-AC-27", "FR-004-AC-28")]
    pub(crate) fn archive(&mut self) -> Result<()> {
        self.usable()?;
        if self.phase() == Phase::Stopping {
            return Err(interrupted(
                "registration cannot be archived until its scope is verified empty",
            ));
        }
        let mut next = self.record.clone();
        next.archived = true;
        self.save(next)
    }
}

type PolicyFiles = [(&'static str, Vec<u8>); 2];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PolicyFile {
    Missing,
    Exact,
    Conflicting,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PublicationObservation {
    pub(crate) allowed_signers: PolicyFile,
    pub(crate) enrollment: PolicyFile,
}

impl PublicationObservation {
    fn complete(self) -> bool {
        self.allowed_signers == PolicyFile::Exact && self.enrollment == PolicyFile::Exact
    }

    fn conflicts(self) -> bool {
        self.allowed_signers == PolicyFile::Conflicting
            || self.enrollment == PolicyFile::Conflicting
    }
}

fn observation(directory: &Dir, files: &PolicyFiles) -> PublicationObservation {
    let status = |(name, expected): &(&str, Vec<u8>)| match directory.read(name) {
        Ok(Some(found)) if &found == expected => PolicyFile::Exact,
        Ok(None) => PolicyFile::Missing,
        Ok(Some(_)) | Err(_) => PolicyFile::Conflicting,
    };
    let [allowed, enrollment] = files;
    PublicationObservation {
        allowed_signers: status(allowed),
        enrollment: status(enrollment),
    }
}

#[cfg(test)]
mod tests;
