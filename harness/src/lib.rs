// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Test-only harness for Signet's authenticator paths: a fake FIDO provider for
//! a real OpenSSH build, the scenario files that script it, and the checks that
//! keep it out of Signet. Nothing here is part of the `ix-signet` package.
#![warn(missing_docs)]
#![deny(clippy::undocumented_unsafe_blocks)]

pub mod authenticator;
pub mod containment;
pub mod provider;
pub mod release_check;
pub mod scenario;

/// Paths of the harness image. Outside it none of them exists, so nothing built
/// here can run a host OpenSSH by mistake.
pub mod image {
    /// OpenSSH built from the verified release tarball.
    pub const OPENSSH_PREFIX: &str = "/opt/signet-harness/openssh";
    /// The real `ssh-keygen` the stand-in runs.
    pub const KEYGEN: &str = "/opt/signet-harness/openssh/bin/ssh-keygen";
    /// The real `ssh` of the same build.
    pub const SSH: &str = "/opt/signet-harness/openssh/bin/ssh";
    /// The real `sshd` of the same build, for a route without a network.
    pub const SSHD: &str = "/opt/signet-harness/openssh/sbin/sshd";
    /// The real `ssh-agent` of the same build.
    pub const SSH_AGENT: &str = "/opt/signet-harness/openssh/bin/ssh-agent";
    /// The real `ssh-add` of the same build.
    pub const SSH_ADD: &str = "/opt/signet-harness/openssh/bin/ssh-add";
    /// The real provider helper of the same build.
    pub const SK_HELPER: &str = "/opt/signet-harness/openssh/libexec/ssh-sk-helper";
    /// The fake FIDO provider.
    pub const PROVIDER: &str = "/opt/signet-harness/lib/libsignet_fido_harness.so";
    /// The stand-in each test installs as its `bin/ssh-keygen`.
    pub const STAND_IN: &str = "/opt/signet-harness/bin/ssh-keygen-stand-in";
    /// The Signet binary under test, built without anything from this crate.
    pub const SIGNET: &str = "/opt/signet-harness/bin/signet";
}
