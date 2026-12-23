// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! What the selected OpenSSH build can do with a key type.
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ix_trace_rs::implements;
use serde::Serialize;

use crate::keys::{KeyType, SignerMode};
use crate::openssh::{child_path, OpenSsh};
use crate::{Error, ErrorCode, ErrorLayer, Machine, Result, UndeclaredTransition};

/// What the selected `ssh-keygen` was observed to do with a key type.
/// Recognition does not mean that a FIDO provider or device works.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeRecognition {
    /// The tool accepted the type by name.
    Recognized,
    /// The tool refused the type by name.
    Refused,
    /// The tool answered with neither.
    Unanswered,
}
/// An option no FIDO enrollment accepts, so a probe stops before any provider loads.
pub(crate) const PROBE_OPTION: &str = "signet-probe";

/// Read the tool's answer to one probe of `key_type`.
#[implements("FR-005-AC-6")]
pub fn classify_type(key_type: KeyType, exit: Option<i32>, stderr: &[u8]) -> TypeRecognition {
    if matches!(exit, None | Some(0)) {
        return TypeRecognition::Unanswered;
    }
    let text = String::from_utf8_lossy(stderr);
    let unknown = format!("unknown key type {}", key_type.keygen_name());
    if text.lines().any(|line| line == unknown) {
        return TypeRecognition::Refused;
    }
    let refused_option =
        format!("Option \"{PROBE_OPTION}\" is unsupported for FIDO authenticator enrollment");
    let recognized = text.lines().any(|line| {
        if key_type.is_security_key() {
            line == refused_option
        } else {
            line.starts_with("Saving key \"") && line.contains("\" failed: ")
        }
    });
    if recognized {
        TypeRecognition::Recognized
    } else {
        TypeRecognition::Unanswered
    }
}

/// The macOS library that serves only Secure Enclave identities; the only
/// external provider Signet ever passes to OpenSSH.
const NATIVE_PROVIDER: &str = "/usr/lib/ssh-keychain.dylib";
/// Where an installation keeps its provider helper, under its prefix, in order.
const HELPER_LOCATIONS: [&str; 7] = [
    "libexec/ssh-sk-helper",
    "libexec/openssh/ssh-sk-helper",
    "libexec/ssh/ssh-sk-helper",
    "lib/openssh/ssh-sk-helper",
    "lib/ssh/ssh-sk-helper",
    "lib/misc/ssh-sk-helper",
    "lib64/misc/ssh-sk-helper",
];
/// An option the helper does not have.
const HELPER_PROBE_OPTION: &str = "-Z";

/// What the sibling `ssh` says its built-in FIDO provider is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderAnswer {
    /// `internal`: a provider is built in.
    BuiltIn,
    /// `$SSH_SK_PROVIDER`: only an external provider.
    ExternalOnly,
    /// Neither.
    Unanswered,
}

/// Read the output of `ssh -G -F none localhost`.
#[implements("FR-005-AC-9")]
pub fn classify_provider(exit: Option<i32>, stdout: &[u8]) -> ProviderAnswer {
    if exit != Some(0) {
        return ProviderAnswer::Unanswered;
    }
    let text = String::from_utf8_lossy(stdout);
    let mut values = text
        .lines()
        .filter_map(|line| line.strip_prefix("securitykeyprovider "));
    match (values.next(), values.next()) {
        (Some("internal"), None) => ProviderAnswer::BuiltIn,
        (Some("$SSH_SK_PROVIDER"), None) => ProviderAnswer::ExternalOnly,
        _ => ProviderAnswer::Unanswered,
    }
}

/// Whether the helper's answer to an unknown option shows that the program and
/// its libraries load: its usage line and exit 1.
#[implements("FR-005-AC-9", "FR-018-AC-18")]
pub fn classify_helper(exit: Option<i32>, stderr: &[u8]) -> bool {
    exit == Some(1)
        && String::from_utf8_lossy(stderr).lines().any(|line| {
            let Some(binary) = line
                .trim_end()
                .strip_prefix("usage: ")
                .and_then(|s| s.strip_suffix(" [-v]"))
            else {
                return false;
            };
            let name = binary.rsplit(std::path::is_separator).next();
            name == Some("ssh-sk-helper") || (cfg!(windows) && name == Some("ssh-sk-helper.exe"))
        })
}

/// Whether the exit status is Windows refusing to start the program because
/// its libraries are missing or do not load. Such a helper gave no answer. Unix
/// exit codes never take these values.
#[implements("FR-005-AC-9")]
pub fn helper_not_started(exit: Option<i32>) -> bool {
    /// `STATUS_INVALID_IMAGE_FORMAT`, `STATUS_DLL_NOT_FOUND`,
    /// `STATUS_ENTRYPOINT_NOT_FOUND` and `STATUS_DLL_INIT_FAILED`.
    const REFUSED: [u32; 4] = [0xC000_007B, 0xC000_0135, 0xC000_0139, 0xC000_0142];
    exit.is_some_and(|exit| REFUSED.contains(&exit.cast_unsigned()))
}

/// The helper of the installation holding `keygen`, if it has one.
#[implements("FR-005-AC-9", "FR-018-AC-18")]
pub fn find_helper(keygen: &Path) -> Option<PathBuf> {
    installation_helper(keygen, std::env::consts::EXE_SUFFIX)
}

#[implements("FR-005-AC-9", "FR-018-AC-18")]
fn installation_helper(keygen: &Path, suffix: &str) -> Option<PathBuf> {
    let directory = keygen.parent()?;
    if suffix == ".exe" {
        let sibling = directory.join("ssh-sk-helper.exe");
        if sibling.is_file() {
            return Some(sibling);
        }
        if !directory.file_name()?.eq_ignore_ascii_case("bin") {
            return None;
        }
    }
    let prefix = directory.parent()?;
    HELPER_LOCATIONS
        .iter()
        .map(|location| prefix.join(format!("{location}{suffix}")))
        .find(|path| path.is_file())
}

#[cfg(test)]
mod windows_layout {
    use super::*;
    use ix_trace_rs::trace;

    #[test]
    #[trace("FR-018-AC-18", "FR-005-AC-9")]
    fn flat_installations_do_not_borrow_a_parent_helper() {
        let base = tempfile::tempdir().unwrap();
        let prefix = base.path().join("libexec");
        std::fs::create_dir(&prefix).unwrap();
        let other = prefix.join("ssh-sk-helper.exe");
        std::fs::write(&other, []).unwrap();
        let flat = base.path().join("OpenSSH");
        std::fs::create_dir(&flat).unwrap();
        let selected = flat.join("ssh-keygen.exe");
        assert_eq!(installation_helper(&selected, ".exe"), None);
        let sibling = flat.join("ssh-sk-helper.exe");
        std::fs::write(&sibling, []).unwrap();
        assert_eq!(installation_helper(&selected, ".exe"), Some(sibling));
        assert_eq!(
            installation_helper(&base.path().join("bin/ssh-keygen.exe"), ".exe"),
            Some(other)
        );
        assert!(!classify_helper(
            Some(1),
            b"usage: other-ssh-sk-helper [-v]\n"
        ));
        for bad in ["ssh-sk-helper/", "ssh-sk-helper/.", "ssh-sk-helper//"] {
            assert!(!classify_helper(
                Some(1),
                format!("usage: {bad} [-v]").as_bytes()
            ));
        }
        assert_eq!(
            classify_helper(Some(1), b"usage: ssh-sk-helper.exe [-v]\r\n"),
            cfg!(windows)
        );
    }
}

/// The tool layer's fact about a key type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ToolFact {
    /// Refused by name.
    Refused,
    /// No answer either way.
    Unanswered,
    /// A recognized type that needs no provider.
    SoftwareRecognized,
    /// A recognized security-key type.
    SecurityKeyRecognized,
}
/// The provider layer's fact for a security-key type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderFact {
    /// Built in, and the helper loads.
    BuiltIn,
    /// Only an external provider.
    ExternalOnly,
    /// Built in, and the helper does not answer as one.
    HelperBroken,
    /// Built in, and Windows could not start the helper.
    HelperNotStarted,
    /// The sibling `ssh` is missing or answered neither way.
    Unanswered,
    /// Built in, and no helper is under the installation.
    HelperNotFound,
}
/// The fact about the macOS native route.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeFact {
    /// The library is present and the helper loads.
    Present,
    /// Not macOS, no library, or a helper that does not load.
    Absent,
    /// The library is present and no helper is under the installation.
    HelperNotFound,
}

/// States of the key capability machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapabilityState {
    /// Nothing asked.
    Unobserved,
    /// A security-key type is recognized; its provider is not yet asked.
    Recognized,
    /// Admits enrollment and signing.
    Available,
    /// No FIDO provider is available to Signet.
    NoFidoProvider,
    /// The tool refused the type.
    Unsupported,
    /// A question got neither accepted answer.
    Undetermined,
}
impl CapabilityState {
    /// Every state.
    pub const ALL: &'static [Self] = &[
        Self::Unobserved,
        Self::Recognized,
        Self::Available,
        Self::NoFidoProvider,
        Self::Unsupported,
        Self::Undetermined,
    ];
    const fn name(self) -> &'static str {
        match self {
            Self::Unobserved => "unobserved",
            Self::Recognized => "recognized",
            Self::Available => "available",
            Self::NoFidoProvider => "no_fido_provider",
            Self::Unsupported => "unsupported",
            Self::Undetermined => "undetermined",
        }
    }
}
/// Events of the key capability machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapabilityEvent {
    /// `observe_key_type`.
    KeyType(ToolFact),
    /// `observe_provider`.
    Provider(ProviderFact),
    /// `observe_native_library`.
    Native(NativeFact),
}
impl CapabilityEvent {
    const fn name(self) -> &'static str {
        match self {
            Self::KeyType(_) => "observe_key_type",
            Self::Provider(_) => "observe_provider",
            Self::Native(_) => "observe_native_library",
        }
    }
}

/// The one transition function of the key capability machine.
#[implements("FR-005-AC-6", "FR-005-AC-9", "FR-005-AC-11")]
pub fn observe(
    state: CapabilityState,
    event: CapabilityEvent,
) -> std::result::Result<CapabilityState, UndeclaredTransition> {
    use CapabilityEvent as Event;
    use CapabilityState as State;
    let undeclared = UndeclaredTransition {
        machine: Machine::KeyCapability,
        state: state.name(),
        event: event.name(),
    };
    match state {
        State::Unobserved => match event {
            Event::KeyType(ToolFact::Refused) => Ok(State::Unsupported),
            Event::KeyType(ToolFact::Unanswered) => Ok(State::Undetermined),
            Event::KeyType(ToolFact::SoftwareRecognized) => Ok(State::Available),
            Event::KeyType(ToolFact::SecurityKeyRecognized) => Ok(State::Recognized),
            Event::Native(NativeFact::Present) => Ok(State::Available),
            Event::Native(NativeFact::Absent) => Ok(State::NoFidoProvider),
            Event::Native(NativeFact::HelperNotFound) => Ok(State::Undetermined),
            Event::Provider(_) => Err(undeclared),
        },
        State::Recognized => match event {
            Event::Provider(ProviderFact::BuiltIn) => Ok(State::Available),
            Event::Provider(ProviderFact::ExternalOnly | ProviderFact::HelperBroken) => {
                Ok(State::NoFidoProvider)
            }
            Event::Provider(
                ProviderFact::Unanswered
                | ProviderFact::HelperNotFound
                | ProviderFact::HelperNotStarted,
            ) => Ok(State::Undetermined),
            Event::KeyType(_) | Event::Native(_) => Err(undeclared),
        },
        State::Available | State::NoFidoProvider | State::Unsupported | State::Undetermined => {
            Err(undeclared)
        }
    }
}

/// The answer of the machine for one key type or signer route.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyCapability {
    /// Admits enrollment and signing.
    Available,
    /// No FIDO provider is available to Signet.
    NoFidoProvider,
    /// The tool refused the type by name.
    Unsupported,
    /// Not established.
    Undetermined,
}
/// A state that is not an answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NotTerminal(pub CapabilityState);
impl TryFrom<CapabilityState> for KeyCapability {
    type Error = NotTerminal;
    fn try_from(state: CapabilityState) -> std::result::Result<Self, NotTerminal> {
        match state {
            CapabilityState::Available => Ok(Self::Available),
            CapabilityState::NoFidoProvider => Ok(Self::NoFidoProvider),
            CapabilityState::Unsupported => Ok(Self::Unsupported),
            CapabilityState::Undetermined => Ok(Self::Undetermined),
            CapabilityState::Unobserved | CapabilityState::Recognized => Err(NotTerminal(state)),
        }
    }
}

/// The question a refused route did not pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityReason {
    /// The tool refused the key type.
    KeyTypeRefused,
    /// The tool answered neither way about the key type.
    KeyTypeUnanswered,
    /// The build has only an external FIDO provider.
    ProviderExternalOnly,
    /// The provider helper does not answer as one.
    HelperBroken,
    /// Windows could not start the provider helper.
    HelperNotStarted,
    /// The sibling `ssh` is missing or answered neither way.
    ProviderUnanswered,
    /// No provider helper is under the installation.
    HelperNotFound,
    /// Not macOS, no native library, or its helper does not load.
    NativeLibraryAbsent,
    /// Native credential service unavailable on this host.
    PlatformUnavailable,
}
impl CapabilityReason {
    const fn layer(self) -> ErrorLayer {
        match self {
            Self::KeyTypeRefused | Self::KeyTypeUnanswered => ErrorLayer::Tool,
            Self::ProviderExternalOnly
            | Self::HelperBroken
            | Self::HelperNotStarted
            | Self::ProviderUnanswered
            | Self::HelperNotFound
            | Self::NativeLibraryAbsent
            | Self::PlatformUnavailable => ErrorLayer::Provider,
        }
    }
    /// The refusal for `key_type` and the selected tool.
    #[implements("FR-005-AC-10")]
    pub fn refusal(self, key_type: KeyType, keygen: &Path) -> Error {
        let name = key_type.keygen_name();
        let path = keygen.display();
        let (capability, message) = match self {
            Self::KeyTypeRefused => (
                name,
                format!("selected ssh-keygen {path} does not support key type {name}"),
            ),
            Self::KeyTypeUnanswered => (
                name,
                format!(
                    "selected ssh-keygen {path} gave no evidence of support for key type {name}"
                ),
            ),
            Self::ProviderExternalOnly => (
                PROVIDER_CAPABILITY,
                format!(
                    "selected ssh-keygen {path} has no FIDO security key provider; select an \
                     OpenSSH build with a built-in FIDO provider"
                ),
            ),
            Self::HelperBroken => (
                PROVIDER_CAPABILITY,
                format!(
                    "the FIDO security key provider helper of {path} does not load; repair it or \
                     select an OpenSSH build with a built-in FIDO provider"
                ),
            ),
            Self::HelperNotStarted => (
                PROVIDER_CAPABILITY,
                format!(
                    "the FIDO security key provider helper of {path} could not start because \
                     Windows could not load its libraries; add the directory of that ssh-keygen \
                     to PATH or select a complete OpenSSH installation"
                ),
            ),
            Self::ProviderUnanswered | Self::HelperNotFound => (
                PROVIDER_CAPABILITY,
                format!(
                    "the FIDO security key provider of {path} could not be established; select a \
                     complete OpenSSH installation with a built-in FIDO provider"
                ),
            ),
            Self::PlatformUnavailable => (
                "platform",
                "Native signing service unavailable on this computer".into(),
            ),
            Self::NativeLibraryAbsent => (
                PROVIDER_CAPABILITY,
                format!(
                    "the macOS FIDO security key provider is not available to {path} on this host"
                ),
            ),
        };
        let mut error = Error::new(ErrorCode::Unavailable, self.layer(), message);
        error.context.insert("capability".into(), capability.into());
        error
            .context
            .insert("keygen".into(), keygen.display().to_string());
        error
    }
}
/// Exit, standard output and diagnostics of one bounded child.
type Captured = (Option<i32>, Vec<u8>, Vec<u8>);
/// Context value naming the missing provider.
const PROVIDER_CAPABILITY: &str = "fido_security_key_provider";

/// What one run of a found helper showed.
enum HelperAnswer {
    /// The expected usage: the program and its libraries load.
    Usage,
    /// Windows refused to start it.
    NotStarted,
    /// Anything else, a hang included.
    Other,
}

#[derive(Debug)]
enum Provider {
    NotNeeded,
    BuiltIn { helper: PathBuf },
    NativeLibrary { helper: PathBuf },
}

/// Proof that one tool can generate and sign with one key type in one mode.
/// Only the capability guard builds it, it is never stored and it cannot be
/// copied:
///
/// ```compile_fail
/// let forged = ix_signet::capability::SignerCapability {
///     keygen: std::path::PathBuf::from("/usr/bin/ssh-keygen"),
/// };
/// ```
///
/// ```compile_fail
/// let forged = ix_signet::capability::SignerCapability::new();
/// ```
#[derive(Debug)]
pub struct SignerCapability {
    keygen: PathBuf,
    mode: SignerMode,
    key_type: KeyType,
    provider: Provider,
}
impl SignerCapability {
    /// The tool the capability was observed for.
    pub fn keygen(&self) -> &Path {
        &self.keygen
    }
    /// The signer mode it was observed for.
    pub const fn mode(&self) -> SignerMode {
        self.mode
    }
    /// The key type it was observed for.
    pub const fn key_type(&self) -> KeyType {
        self.key_type
    }
    /// Refuse, before any child starts, a capability observed for another tool,
    /// mode or key type.
    #[implements("FR-005-AC-12")]
    pub fn check(&self, tool: &OpenSsh, mode: SignerMode, key_type: KeyType) -> Result<()> {
        if self.keygen != tool.path() || self.mode != mode || self.key_type != key_type {
            return Err(Error::new(
                ErrorCode::Unavailable,
                ErrorLayer::Tool,
                "signer capability was observed for another tool, mode or key type",
            ));
        }
        Ok(())
    }
    /// Give a security-key child the checked helper and, for the native route
    /// only, the one external provider.
    #[implements("FR-005-AC-11")]
    pub(crate) fn provide(&self, command: &mut Command) {
        match &self.provider {
            Provider::NotNeeded => {}
            Provider::BuiltIn { helper } => {
                command.env("SSH_SK_HELPER", child_path(helper).as_os_str());
            }
            Provider::NativeLibrary { helper } => {
                command
                    .env("SSH_SK_HELPER", child_path(helper).as_os_str())
                    .env("SSH_SK_PROVIDER", NATIVE_PROVIDER);
            }
        }
    }
}

#[cfg(test)]
impl SignerCapability {
    /// The capability of a route [`OpenSsh::granted`] names.
    fn granted(tool: &OpenSsh, key_type: KeyType, mode: SignerMode) -> Self {
        Self {
            keygen: tool.path().to_owned(),
            mode,
            key_type,
            provider: Provider::NotNeeded,
        }
    }
}

/// The observed answer for one route, with what it lacks.
#[derive(Debug)]
pub struct Assessment {
    capability: KeyCapability,
    reason: Option<CapabilityReason>,
    signer: SignerCapability,
}
impl Assessment {
    /// The machine's answer.
    pub const fn capability(&self) -> KeyCapability {
        self.capability
    }
    /// Why the route is refused; none when it is available.
    pub const fn reason(&self) -> Option<CapabilityReason> {
        self.reason
    }
    /// The signer capability, only for an available route.
    #[implements("FR-005-AC-7", "FR-005-AC-10", "FR-005-AC-12")]
    pub fn admit(self) -> Result<SignerCapability> {
        match (self.capability, self.reason) {
            (KeyCapability::Available, None) => Ok(self.signer),
            (_, Some(reason)) => Err(reason.refusal(self.signer.key_type, &self.signer.keygen)),
            (_, None) => Err(Error::new(
                ErrorCode::Unavailable,
                ErrorLayer::Tool,
                "key capability is not available",
            )),
        }
    }
}

/// A key type the selected tool was observed to recognize. Verification takes
/// this value; it never asks about a provider.
#[derive(Debug)]
pub struct Recognized {
    keygen: PathBuf,
    key_type: KeyType,
}
impl Recognized {
    /// The recognizing tool.
    pub fn keygen(&self) -> &Path {
        &self.keygen
    }
    /// The recognized key type.
    pub const fn key_type(&self) -> KeyType {
        self.key_type
    }
}

impl OpenSsh {
    /// Observe whether this tool recognizes a key type, by asking it to generate
    /// one into a directory that does not exist. Writes no key, loads no FIDO
    /// provider and never prompts. A tool that hangs, floods or cannot start has
    /// not answered.
    #[implements("FR-005-AC-6", "FR-003-AC-13")]
    pub fn type_recognition(&self, key_type: KeyType) -> Result<TypeRecognition> {
        let directory = tempfile::tempdir().map_err(Error::io_at(ErrorLayer::Tool))?;
        let command = self.probe_command(key_type, directory.path());
        Ok(match self.answer(command)? {
            Some((exit, _, stderr)) => classify_type(key_type, exit, &stderr),
            None => TypeRecognition::Unanswered,
        })
    }
    /// The recognition token verification needs, or the refusal.
    #[implements("FR-003-AC-12", "FR-003-AC-13", "FR-017-AC-8")]
    pub fn recognize(&self, key_type: KeyType) -> Result<Recognized> {
        let reason = match self.type_recognition(key_type)? {
            TypeRecognition::Recognized => {
                return Ok(Recognized {
                    keygen: self.path().to_owned(),
                    key_type,
                })
            }
            TypeRecognition::Refused => CapabilityReason::KeyTypeRefused,
            TypeRecognition::Unanswered => CapabilityReason::KeyTypeUnanswered,
        };
        Err(reason.refusal(key_type, self.path()))
    }
    /// Observe the key capability of one route afresh.
    #[implements("FR-005-AC-6", "FR-005-AC-9", "FR-005-AC-11", "FR-018-AC-3")]
    pub fn assess(&self, key_type: KeyType, mode: SignerMode) -> Result<Assessment> {
        if mode.platform_key() {
            let reason = if !crate::native::available(mode) {
                Some(CapabilityReason::PlatformUnavailable)
            } else if !crate::keys::primary_key_types(mode, crate::keys::default_class(mode))
                .contains(&key_type)
            {
                Some(CapabilityReason::KeyTypeRefused)
            } else {
                match self.type_recognition(key_type)? {
                    TypeRecognition::Recognized => None,
                    TypeRecognition::Refused => Some(CapabilityReason::KeyTypeRefused),
                    TypeRecognition::Unanswered => Some(CapabilityReason::KeyTypeUnanswered),
                }
            };
            return Ok(Assessment {
                capability: match reason {
                    None => KeyCapability::Available,
                    Some(CapabilityReason::KeyTypeRefused) => KeyCapability::Unsupported,
                    Some(_) => KeyCapability::Undetermined,
                },
                reason,
                signer: SignerCapability {
                    keygen: self.path().to_owned(),
                    mode,
                    key_type,
                    provider: Provider::NotNeeded,
                },
            });
        }
        let mut state = CapabilityState::Unobserved;
        let mut reason = None;
        let mut provider = Provider::NotNeeded;
        if mode == SignerMode::MacosNative {
            let (fact, helper) = self.native_fact()?;
            state = observe(state, CapabilityEvent::Native(fact))?;
            reason = match fact {
                NativeFact::Present => None,
                NativeFact::Absent => Some(CapabilityReason::NativeLibraryAbsent),
                NativeFact::HelperNotFound => Some(CapabilityReason::HelperNotFound),
            };
            if let Some(helper) = helper {
                provider = Provider::NativeLibrary { helper };
            }
        } else {
            let fact = match self.type_recognition(key_type)? {
                TypeRecognition::Refused => ToolFact::Refused,
                TypeRecognition::Unanswered => ToolFact::Unanswered,
                TypeRecognition::Recognized if key_type.is_security_key() => {
                    ToolFact::SecurityKeyRecognized
                }
                TypeRecognition::Recognized => ToolFact::SoftwareRecognized,
            };
            state = observe(state, CapabilityEvent::KeyType(fact))?;
            match fact {
                ToolFact::Refused => reason = Some(CapabilityReason::KeyTypeRefused),
                ToolFact::Unanswered => reason = Some(CapabilityReason::KeyTypeUnanswered),
                ToolFact::SoftwareRecognized => {}
                ToolFact::SecurityKeyRecognized => {
                    let (fact, helper) = self.provider_fact()?;
                    state = observe(state, CapabilityEvent::Provider(fact))?;
                    reason = match fact {
                        ProviderFact::BuiltIn => None,
                        ProviderFact::ExternalOnly => Some(CapabilityReason::ProviderExternalOnly),
                        ProviderFact::HelperBroken => Some(CapabilityReason::HelperBroken),
                        ProviderFact::HelperNotStarted => Some(CapabilityReason::HelperNotStarted),
                        ProviderFact::Unanswered => Some(CapabilityReason::ProviderUnanswered),
                        ProviderFact::HelperNotFound => Some(CapabilityReason::HelperNotFound),
                    };
                    if let Some(helper) = helper {
                        provider = Provider::BuiltIn { helper };
                    }
                }
            }
        }
        let capability = KeyCapability::try_from(state).map_err(|_| {
            Error::new(
                ErrorCode::Unavailable,
                ErrorLayer::Tool,
                "key capability observation did not finish",
            )
        })?;
        Ok(Assessment {
            capability,
            reason,
            signer: SignerCapability {
                keygen: self.path().to_owned(),
                mode,
                key_type,
                provider,
            },
        })
    }
    /// The signer capability generation, signing and begin require.
    #[implements("FR-005-AC-7", "FR-005-AC-12")]
    pub fn signer_capability(
        &self,
        key_type: KeyType,
        mode: SignerMode,
    ) -> Result<SignerCapability> {
        #[cfg(test)]
        if self.granted.contains(&(key_type, mode)) {
            return Ok(SignerCapability::granted(self, key_type, mode));
        }
        self.assess(key_type, mode)?.admit()
    }
    /// A bounded child's result, or none when the child gave no answer within
    /// its bounds.
    fn answer(&self, command: Command) -> Result<Option<Captured>> {
        // An operation whose own deadline has passed has timed out; it has not
        // learned anything about the tool.
        let spent = self.deadline_passed();
        match self.capture(command) {
            Ok(result) => Ok(Some(result)),
            Err(error) if spent || self.deadline_passed() => Err(error),
            Err(error) => match error.code {
                ErrorCode::Timeout | ErrorCode::Oversized | ErrorCode::Unavailable => Ok(None),
                _ => Err(error),
            },
        }
    }
    /// The provider question, asked of the `ssh` beside the resolved tool only.
    #[implements("FR-005-AC-9")]
    pub fn provider_fact(&self) -> Result<(ProviderFact, Option<PathBuf>)> {
        let ssh = self
            .path()
            .with_file_name(if cfg!(windows) { "ssh.exe" } else { "ssh" });
        if !ssh.is_file() {
            return Ok((ProviderFact::Unanswered, None));
        }
        let answer = match self.answer(self.provider_command(&ssh))? {
            Some((exit, stdout, _)) => classify_provider(exit, &stdout),
            None => ProviderAnswer::Unanswered,
        };
        Ok(match answer {
            ProviderAnswer::ExternalOnly => (ProviderFact::ExternalOnly, None),
            ProviderAnswer::Unanswered => (ProviderFact::Unanswered, None),
            ProviderAnswer::BuiltIn => match find_helper(self.path()) {
                None => (ProviderFact::HelperNotFound, None),
                Some(helper) => match self.helper_answer(&helper)? {
                    HelperAnswer::Usage => (ProviderFact::BuiltIn, Some(helper)),
                    HelperAnswer::NotStarted => (ProviderFact::HelperNotStarted, None),
                    HelperAnswer::Other => (ProviderFact::HelperBroken, None),
                },
            },
        })
    }
    #[implements("FR-005-AC-11")]
    fn native_fact(&self) -> Result<(NativeFact, Option<PathBuf>)> {
        let present = cfg!(target_os = "macos") && Path::new(NATIVE_PROVIDER).is_file();
        #[cfg(all(test, target_os = "linux", feature = "cli"))]
        let present = present || simulated_native::matches(self.path());
        if !present {
            return Ok((NativeFact::Absent, None));
        }
        Ok(match find_helper(self.path()) {
            None => (NativeFact::HelperNotFound, None),
            Some(helper) => match self.helper_answer(&helper)? {
                HelperAnswer::Usage => (NativeFact::Present, Some(helper)),
                HelperAnswer::NotStarted | HelperAnswer::Other => (NativeFact::Absent, None),
            },
        })
    }
    /// A configuration dump: reads no file, resolves no name, connects to
    /// nothing and loads no provider.
    fn provider_command(&self, ssh: &Path) -> Command {
        let mut command = self.environment(Command::new(ssh));
        command
            .args(["-G", "-F", "none", "localhost"])
            .stdin(Stdio::null());
        command
    }
    /// Run the helper with an option it lacks, so it ends before reading a
    /// request or opening a provider.
    fn helper_answer(&self, helper: &Path) -> Result<HelperAnswer> {
        let mut command = self.environment(Command::new(helper));
        command.arg(HELPER_PROBE_OPTION).stdin(Stdio::null());
        Ok(match self.answer(command)? {
            Some((exit, _, stderr)) if classify_helper(exit, &stderr) => HelperAnswer::Usage,
            Some((exit, ..)) if helper_not_started(exit) => HelperAnswer::NotStarted,
            _ => HelperAnswer::Other,
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::Duration;

    use ix_trace_rs::trace;

    use super::{classify_type, Provider, SignerCapability, TypeRecognition};
    use crate::keys::{KeyType, SignerMode};
    use crate::openssh::OpenSsh;
    use crate::{ErrorCode, ErrorLayer};

    fn this_program() -> OpenSsh {
        // Only built commands are inspected, so any existing file serves.
        OpenSsh::new(&std::env::current_exe().unwrap()).unwrap()
    }
    fn environment(command: &Command, name: &str) -> Option<Option<PathBuf>> {
        command
            .get_envs()
            .find(|(key, _)| *key == OsStr::new(name))
            .map(|(_, value)| value.map(PathBuf::from))
    }

    #[test]
    #[trace("FR-005-AC-11")]
    fn ambient_provider_helper_and_agent_select_nothing_for_a_child() {
        let tool = this_program();
        let capability = |provider| SignerCapability {
            keygen: tool.path().to_owned(),
            mode: SignerMode::YubikeyTouch,
            key_type: KeyType::Ed25519Sk,
            provider,
        };
        let helper = PathBuf::from("/opt/x/libexec/ssh-sk-helper");
        for (provider, expected_helper, expected_provider) in [
            (Provider::NotNeeded, None, None),
            (
                Provider::BuiltIn {
                    helper: helper.clone(),
                },
                Some(helper.clone()),
                None,
            ),
            (
                Provider::NativeLibrary {
                    helper: helper.clone(),
                },
                Some(helper.clone()),
                Some(PathBuf::from("/usr/lib/ssh-keychain.dylib")),
            ),
        ] {
            let mut command = tool.command();
            capability(provider).provide(&mut command);
            // `Some(None)` is a variable removed from the child.
            assert_eq!(environment(&command, "SSH_AUTH_SOCK"), Some(None));
            assert_eq!(
                environment(&command, "SSH_SK_HELPER"),
                Some(expected_helper)
            );
            assert_eq!(
                environment(&command, "SSH_SK_PROVIDER"),
                Some(expected_provider)
            );
        }
        for command in [tool.provider_command(Path::new("ssh")), tool.command()] {
            for name in ["SSH_SK_PROVIDER", "SSH_SK_HELPER", "SSH_AUTH_SOCK"] {
                assert_eq!(environment(&command, name), Some(None), "{name}");
            }
        }
    }

    #[test]
    #[trace("FR-005-AC-6", "FR-005-AC-9")]
    fn the_provider_question_is_a_configuration_dump_that_reads_no_file() {
        let command = this_program().provider_command(Path::new("ssh"));
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            ["-G", "-F", "none", "localhost"]
        );
    }

    #[test]
    #[trace("FR-005-AC-12")]
    fn a_capability_of_another_tool_mode_or_type_refuses() {
        let tool = this_program();
        let capability = SignerCapability {
            keygen: tool.path().to_owned(),
            mode: SignerMode::Software,
            key_type: KeyType::Ed25519,
            provider: Provider::NotNeeded,
        };
        capability
            .check(&tool, SignerMode::Software, KeyType::Ed25519)
            .unwrap();
        let other = OpenSsh::new(Path::new("/usr/bin/false")).unwrap();
        for refused in [
            capability.check(&other, SignerMode::Software, KeyType::Ed25519),
            capability.check(&tool, SignerMode::YubikeyTouch, KeyType::Ed25519),
            capability.check(&tool, SignerMode::Software, KeyType::Ecdsa),
        ] {
            let error = refused.unwrap_err();
            assert_eq!(
                (error.code, error.layer),
                (ErrorCode::Unavailable, ErrorLayer::Tool)
            );
        }
    }

    #[test]
    #[trace("FR-005-AC-6", "FR-003-AC-5")]
    fn a_tool_that_floods_hangs_or_says_nothing_has_not_answered() {
        for (program, limit) in [
            ("/usr/bin/yes", Duration::from_secs(5)),
            ("/usr/bin/false", Duration::from_secs(5)),
            ("/usr/bin/true", Duration::from_secs(5)),
            // No time to answer: the same path a hanging tool takes.
            ("/usr/bin/true", Duration::ZERO),
        ] {
            let tool = OpenSsh::new(Path::new(program))
                .unwrap()
                .with_limits(limit, 1024);
            assert_eq!(
                tool.type_recognition(KeyType::Ed25519).unwrap(),
                TypeRecognition::Unanswered,
                "{program}"
            );
        }
        assert_eq!(
            classify_type(KeyType::Ed25519, None, b""),
            TypeRecognition::Unanswered
        );
    }

    #[test]
    #[trace("FR-005-AC-6")]
    fn recognition_needs_positive_evidence_from_the_tool() {
        let option =
            b"Option \"signet-probe\" is unsupported for FIDO authenticator enrollment\r\n";
        let saving = b"Saving key \"/x/absent/key\" failed: No such file or directory\n";
        for (key_type, exit, stderr, expected) in [
            (
                KeyType::Ed25519Sk,
                Some(255),
                option.as_slice(),
                TypeRecognition::Recognized,
            ),
            (
                KeyType::Mldsa44Ed25519,
                Some(1),
                saving.as_slice(),
                TypeRecognition::Recognized,
            ),
            (
                KeyType::Ecdsa384Sk,
                Some(255),
                b"unknown key type ecdsa384-sk\n".as_slice(),
                TypeRecognition::Refused,
            ),
            // Evidence for the other family of types does not count.
            (
                KeyType::Ed25519Sk,
                Some(1),
                saving.as_slice(),
                TypeRecognition::Unanswered,
            ),
            (
                KeyType::Ed25519,
                Some(255),
                option.as_slice(),
                TypeRecognition::Unanswered,
            ),
            (
                KeyType::Ed25519,
                Some(0),
                saving.as_slice(),
                TypeRecognition::Unanswered,
            ),
            (
                KeyType::Ed25519,
                None,
                saving.as_slice(),
                TypeRecognition::Unanswered,
            ),
            (
                KeyType::Ed25519,
                Some(1),
                b"".as_slice(),
                TypeRecognition::Unanswered,
            ),
        ] {
            assert_eq!(
                classify_type(key_type, exit, stderr),
                expected,
                "{key_type:?} {exit:?} {}",
                String::from_utf8_lossy(stderr)
            );
        }
    }
}

#[cfg(all(test, target_os = "linux", feature = "cli"))]
mod simulated_native {
    use std::os::unix::fs::MetadataExt;
    use std::sync::OnceLock;

    use super::*;
    use ix_trace_rs::trace;

    // One isolated test process per installation. Only the platform/library
    // observation is substituted. The helper still has to load successfully.
    static KEYGEN: OnceLock<PathBuf> = OnceLock::new();

    pub(super) fn matches(path: &Path) -> bool {
        KEYGEN.get().is_some_and(|keygen| keygen == path)
    }

    /// PTY child of the platform stories. Only the image's hard-linked
    /// stand-in can supply the simulated native provider.
    #[test]
    #[ignore = "driven by the Docker platform stories inside a private installation"]
    #[trace("NFR-002-AC-2", "FR-007-AC-12")]
    fn terminal() {
        run(crate::tui::host::Platform::Mac);
    }

    #[test]
    #[ignore = "driven by the Docker platform stories inside a private installation"]
    #[trace("NFR-002-AC-2", "FR-007-AC-16")]
    fn windows_terminal() {
        run(crate::tui::host::Platform::Windows);
    }

    #[test]
    #[ignore = "driven by the isolated Docker TUI stories"]
    #[trace("FR-018-AC-6", "FR-018-AC-7", "NFR-002-AC-2")]
    fn hello_terminal() {
        crate::native::SIMULATED
            .set(SignerMode::WindowsHello)
            .unwrap();
        run(crate::tui::host::Platform::Windows);
    }

    #[test]
    #[ignore = "driven by the isolated Docker TUI stories"]
    #[trace("FR-018-AC-6", "FR-018-AC-7", "NFR-002-AC-2")]
    fn fingerprint_terminal() {
        crate::native::SIMULATED
            .set(SignerMode::LinuxFingerprint)
            .unwrap();
        run(crate::tui::host::Platform::Linux);
    }

    fn run(platform: crate::tui::host::Platform) {
        let root = std::env::current_dir().unwrap();
        let tool = root.join("bin/ssh-keygen");
        let installed = std::fs::symlink_metadata(&tool).unwrap();
        let fixture = std::fs::metadata("/opt/signet-harness/bin/ssh-keygen-stand-in").unwrap();
        assert!(installed.is_file());
        assert_eq!(
            (installed.dev(), installed.ino()),
            (fixture.dev(), fixture.ino())
        );
        if platform == crate::tui::host::Platform::Mac {
            KEYGEN.set(tool.clone()).unwrap();
        }
        crate::tui::host::SIMULATED.set(platform).unwrap();
        let home = root.join("home");
        let policy = home.join("policy");
        if platform == crate::tui::host::Platform::Mac {
            crate::tui::native_fixture(&home, &tool, &policy).unwrap();
        } else {
            crate::tui::run(&home, &tool, &policy, &Default::default()).unwrap();
        }
    }
}
