// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Private broker interface for integrated terminal registration.
use std::fs::File;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::enrollment::EnrollmentPlan;
use crate::keys::{KeyChoice, KeyRole, KeyType};
use crate::openssh::OpenSsh;
use crate::{Error, ErrorCode, ErrorLayer, Result};

#[cfg(signet_registration_linked)]
mod broker;
#[cfg(signet_registration_linked)]
mod engine;
pub(crate) mod memory;
#[cfg(signet_registration_linked)]
mod protocol;
#[cfg(unix)]
mod scope;

const MAX_SECRET: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Public actions authorized by the registration protocol.
pub enum Event {
    /// Collect a file passphrase.
    RequestPassphrase,
    /// Confirm the file passphrase.
    ConfirmPassphrase,
    /// Obtain explicit activation and collect a security key PIN.
    RequestPin,
    /// Disable typing during the bound provider call.
    ProviderCallStarted,
    /// A provider call completed successfully.
    ProviderComplete,
    /// An encrypted result is being verified.
    Checking,
}

/// Terminal driver's response to a typed registration event.
pub enum Reply {
    /// Acknowledge a status update.
    Continue,
    /// Submit one freshly entered value.
    Secret(Secret),
    /// Revoke the operation.
    Cancel,
}

/// A bounded UTF-8 credential buffer which clears bytes on editing and drop.
pub struct Secret {
    bytes: Option<memory::LockedBytes>,
    len: usize,
}

impl Secret {
    /// Allocate protected space before enabling a terminal editor.
    pub fn try_new() -> Option<Self> {
        Some(Self {
            bytes: Some(memory::LockedBytes::new(MAX_SECRET + 1)?),
            len: 0,
        })
    }

    /// Create an empty buffer with a fixed allocation.
    pub fn new() -> Self {
        Self {
            bytes: memory::LockedBytes::new(MAX_SECRET + 1),
            len: 0,
        }
    }

    /// Append one printable character, returning whether it fits.
    pub fn push(&mut self, ch: char) -> bool {
        let end = self.len + ch.len_utf8();
        if ch.is_control() || end > MAX_SECRET {
            return false;
        }
        let Some(bytes) = self.bytes.as_mut() else {
            return false;
        };
        ch.encode_utf8(&mut bytes.as_mut_slice()[self.len..end]);
        self.len = end;
        true
    }

    /// Erase the last character if present.
    pub fn pop(&mut self) {
        let Some(bytes) = self.bytes.as_mut() else {
            return;
        };
        if self.len == 0 {
            return;
        }
        let bytes = bytes.as_mut_slice();
        let mut start = self.len - 1;
        while start > 0 && bytes[start] & 0xc0 == 0x80 {
            start -= 1;
        }
        bytes[start..self.len].zeroize();
        self.len = start;
    }

    /// Erase the current value.
    pub fn clear(&mut self) {
        if let Some(bytes) = self.bytes.as_mut() {
            bytes.as_mut_slice()[..self.len].zeroize();
        }
        self.len = 0;
    }

    /// Number of entered characters.
    pub fn len(&self) -> usize {
        self.wire()
            .iter()
            .filter(|&&byte| byte & 0xc0 != 0x80)
            .count()
    }

    /// Whether the value is empty.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Check a second entry against the first.
    pub fn matches(&self, other: &Self) -> bool {
        self.wire() == other.wire()
    }

    /// Make a separate cleared-on-drop buffer for the broker reply.
    pub fn duplicate(&self) -> Self {
        let mut copy = Self::new();
        if let Some(bytes) = copy.bytes.as_mut() {
            bytes.as_mut_slice()[..self.len].copy_from_slice(self.wire());
            copy.len = self.len;
        }
        copy
    }

    #[cfg(signet_registration_linked)]
    fn from_wire(bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes).map_err(|_| failed())?;
        if text.is_empty() || text.len() > MAX_SECRET || text.chars().any(char::is_control) {
            return Err(failed());
        }
        let mut secret = Self::new();
        secret.bytes.as_mut().ok_or_else(failed)?.as_mut_slice()[..bytes.len()]
            .copy_from_slice(bytes);
        secret.len = bytes.len();
        Ok(secret)
    }

    fn wire(&self) -> &[u8] {
        self.bytes
            .as_ref()
            .map_or(&[], |bytes| &bytes.as_slice()[..self.len])
    }

    #[cfg(signet_registration_linked)]
    fn as_c_ptr(&self) -> *const libc::c_char {
        self.bytes
            .as_ref()
            .map_or(std::ptr::null(), |bytes| bytes.as_slice().as_ptr().cast())
    }
}

impl Default for Secret {
    fn default() -> Self {
        Self::new()
    }
}

/// One generated role already admitted by the enrollment plan.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Request {
    /// Durable unique attempt identity.
    pub attempt: Uuid,
    /// Durable unique supervisor scope.
    pub scope: Uuid,
    /// Exact admitted role, route and type.
    pub choice: KeyChoice,
    /// Shared monotonic deadline for the whole operation.
    pub deadline: Instant,
}

/// Which isolated image belongs to a binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WorkerPhase {
    /// Generates the encrypted candidate.
    Generation,
    /// Reopens the candidate and derives its identity.
    Verification,
}

/// The externally persisted binding of a gated image.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScopeBinding {
    /// Scope assigned in the saved attempt.
    pub scope: Uuid,
    /// Purpose of this image.
    pub phase: WorkerPhase,
    /// Kernel process group containing the image and provider descendants.
    pub process_group: u32,
    /// Kernel start stamp of the singleton worker, if the host reports one.
    pub birth: Option<[u64; 2]>,
}

/// True only when an independently opened scope file and every bound group
/// positively establish absence.
pub(crate) fn scope_empty(scope_lock: &File, bindings: &[ScopeBinding]) -> bool {
    #[cfg(unix)]
    {
        scope::stop_proof(scope_lock, bindings)
    }
    #[cfg(not(unix))]
    {
        let _ = (scope_lock, bindings);
        false
    }
}

/// Exact encrypted pair after independent verification and worker reap.
pub(crate) struct VerifiedCandidate {
    request: Request,
    private: Vec<u8>,
    public: Vec<u8>,
    provenance: &'static str,
}

impl VerifiedCandidate {
    /// The originating durable attempt.
    pub const fn attempt(&self) -> Uuid {
        self.request.attempt
    }

    /// Role bound into the transcript.
    pub const fn role(&self) -> KeyRole {
        self.request.choice.role()
    }

    /// Type independently identified by the verifier.
    pub const fn key_type(&self) -> KeyType {
        self.request.choice.key_type()
    }

    /// Encrypted OpenSSH file bytes.
    pub fn private_key(&self) -> &[u8] {
        &self.private
    }

    /// Exact OpenSSH public key line including its newline.
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// Qualification that produced the pair.
    pub const fn provenance(&self) -> &'static str {
        self.provenance
    }
}

/// A safe, public reason why a plan has no integrated registration route.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub(crate) enum Unavailable {
    /// This binary has no matching packaged registration worker.
    #[error("integrated registration is unavailable for this installation")]
    Package,
    /// The selected plan has a route or type outside this package.
    #[cfg(signet_registration_linked)]
    #[error("this key plan does not have a qualified integrated registration route")]
    Route,
    /// The installation or host does not enforce the image boundary.
    #[cfg(signet_registration_linked)]
    #[error("integrated registration requires a verified installation and process scope")]
    Host,
}

/// An operation launcher admitted for one fixed enrollment plan.
pub(crate) struct QualifiedWorker {
    #[cfg(signet_registration_linked)]
    package: broker::Package,
    #[cfg(signet_registration_linked)]
    plan: EnrollmentPlan,
}

/// Check the installed pair and ensure each selected route can run.
pub(crate) fn qualify(
    tool: &OpenSsh,
    plan: &EnrollmentPlan,
) -> std::result::Result<QualifiedWorker, Unavailable> {
    #[cfg(signet_registration_linked)]
    {
        broker::qualify(tool, plan)
    }
    #[cfg(not(signet_registration_linked))]
    {
        let _ = (tool, plan);
        Err(Unavailable::Package)
    }
}

impl QualifiedWorker {
    /// Stable package identity used in a sealed role record.
    pub fn provenance(&self) -> &'static str {
        #[cfg(signet_registration_linked)]
        {
            self.package.provenance()
        }
        #[cfg(not(signet_registration_linked))]
        {
            "unavailable"
        }
    }

    /// Execute one gated generation and isolated verification. The binder must
    /// durably save each binding before it returns successfully. The prompt
    /// driver must return by the supplied deadline, including while awaiting input.
    pub fn run(
        &self,
        request: Request,
        scope_lock: &File,
        bind: impl FnMut(ScopeBinding) -> Result<()>,
        interact: impl FnMut(Event, Instant) -> Reply,
        cancelled: &AtomicBool,
    ) -> Result<VerifiedCandidate> {
        #[cfg(signet_registration_linked)]
        {
            broker::run(self, request, scope_lock, bind, interact, cancelled)
        }
        #[cfg(not(signet_registration_linked))]
        {
            let _ = (
                request.scope,
                request.deadline,
                scope_lock,
                bind,
                interact,
                cancelled,
            );
            Err(Error::new(
                ErrorCode::Unavailable,
                ErrorLayer::Tool,
                Unavailable::Package.to_string(),
            ))
        }
    }
}

/// Dispatch the private worker subcommand before parsing public CLI options.
#[cfg(signet_registration_linked)]
pub fn worker_entry() -> Option<std::process::ExitCode> {
    broker::worker_entry()
}

#[cfg(signet_registration_linked)]
fn failed() -> Error {
    Error::new(
        ErrorCode::AttemptFailed,
        ErrorLayer::Tool,
        "the registration worker did not complete the bound operation",
    )
}
