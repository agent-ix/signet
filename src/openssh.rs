// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! OpenSSH owns keys, SSHSIG and certificates. Observation algorithm extracted
//! from EA signature_verify / signature_verify_host; consumer migration is separate.
#[cfg(feature = "runtime")]
use std::{
    fs::File,
    io::{IsTerminal, Read, Seek},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};

use crate::authenticator::is_ssh_sha256_fingerprint as is_fingerprint;
#[cfg(feature = "runtime")]
use crate::statement::validate_atom;
#[cfg(feature = "runtime")]
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Available OpenSSH signing routes; these are declarations, not attestations.
#[cfg(feature = "runtime")]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
#[serde(rename_all = "snake_case")]
pub enum SignerMode {
    /// Disposable software Ed25519 fixture.
    Software,
    /// YubiKey FIDO user-presence mode.
    YubikeyTouch,
    /// FIDO user verification (PIN or biometric), not PIN-specific evidence.
    YubikeyUv,
    /// FIDO signing without required presence.
    YubikeyNoTouch,
    /// Existing macOS native SK handle with Apple's measured provider.
    MacosNative,
}
/// How a command may interact with a local operator.
#[cfg(feature = "runtime")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PromptMode {
    /// Exclusive inherited local terminal; no transcript or secret collection.
    LocalTerminal,
    /// Explicit unencrypted software fixtures only; never a device prompt.
    BatchFixture,
}
pub use crate::authenticator::AuthenticatorClass;
/// OpenSSH key types Signet knows, and the one definition of their names.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum KeyType {
    /// RSA.
    Rsa,
    /// DSA, which current OpenSSH no longer implements.
    Dsa,
    /// ECDSA over a NIST curve.
    Ecdsa,
    /// Ed25519.
    Ed25519,
    /// FIDO ECDSA P-256.
    EcdsaSk,
    /// FIDO Ed25519.
    Ed25519Sk,
    /// FIDO ECDSA P-384.
    Ecdsa384Sk,
    /// ML-DSA-44 and Ed25519 composite.
    Mldsa44Ed25519,
    /// ML-DSA-87 and P-384 composite.
    Mldsa87P384,
}
impl KeyType {
    /// Every known key type.
    pub const ALL: &'static [Self] = &[
        Self::Rsa,
        Self::Dsa,
        Self::Ecdsa,
        Self::Ed25519,
        Self::EcdsaSk,
        Self::Ed25519Sk,
        Self::Ecdsa384Sk,
        Self::Mldsa44Ed25519,
        Self::Mldsa87P384,
    ];
    /// Name `ssh-keygen -t` selects this type by.
    pub const fn keygen_name(self) -> &'static str {
        match self {
            Self::Rsa => "rsa",
            Self::Dsa => "dsa",
            Self::Ecdsa => "ecdsa",
            Self::Ed25519 => "ed25519",
            Self::EcdsaSk => "ecdsa-sk",
            Self::Ed25519Sk => "ed25519-sk",
            Self::Ecdsa384Sk => "ecdsa384-sk",
            Self::Mldsa44Ed25519 => "mldsa44-ed25519",
            Self::Mldsa87P384 => "mldsa87-p384",
        }
    }
    /// Exact plain and certificate names accepted from a successful
    /// `ssh-keygen -Y verify` record. Empty for a type no release implements.
    #[implements("FR-003-AC-11")]
    pub const fn verify_names(self) -> &'static [&'static str] {
        match self {
            Self::Rsa => &["RSA", "RSA-CERT"],
            Self::Dsa => &["DSA", "DSA-CERT"],
            Self::Ecdsa => &["ECDSA", "ECDSA-CERT"],
            Self::Ed25519 => &["ED25519", "ED25519-CERT"],
            Self::EcdsaSk => &["ECDSA-SK", "ECDSA-SK-CERT"],
            Self::Ed25519Sk => &["ED25519-SK", "ED25519-SK-CERT"],
            Self::Ecdsa384Sk => &["ECDSA384-SK", "ECDSA384-SK-CERT"],
            Self::Mldsa44Ed25519 => &["MLDSA44-ED25519", "MLDSA44-ED25519-CERT"],
            Self::Mldsa87P384 => &[],
        }
    }
    #[cfg(feature = "runtime")]
    const fn is_security_key(self) -> bool {
        match self {
            Self::EcdsaSk | Self::Ed25519Sk | Self::Ecdsa384Sk => true,
            Self::Rsa
            | Self::Dsa
            | Self::Ecdsa
            | Self::Ed25519
            | Self::Mldsa44Ed25519
            | Self::Mldsa87P384 => false,
        }
    }
}
/// What the selected `ssh-keygen` was observed to do with a key type. Support
/// means the tool recognizes the type, not that a FIDO provider or device works.
#[cfg(feature = "runtime")]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeySupport {
    /// The tool recognized the type.
    Supported,
    /// The tool refused the type by name.
    Unsupported,
    /// The tool answered with neither.
    Undetermined,
}
/// An option no FIDO enrollment accepts, so a probe stops before any provider loads.
#[cfg(feature = "runtime")]
const PROBE_OPTION: &str = "signet-probe";
#[cfg(feature = "runtime")]
#[implements("FR-005-AC-6")]
fn classify_probe(key_type: KeyType, exit: Option<i32>, stderr: &[u8]) -> KeySupport {
    if matches!(exit, None | Some(0)) {
        return KeySupport::Undetermined;
    }
    let text = String::from_utf8_lossy(stderr);
    let unknown = format!("unknown key type {}", key_type.keygen_name());
    if text.lines().any(|line| line == unknown) {
        return KeySupport::Unsupported;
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
        KeySupport::Supported
    } else {
        KeySupport::Undetermined
    }
}
#[cfg(feature = "runtime")]
impl SignerMode {
    /// Key type this mode generates; an imported identity has none.
    #[implements("FR-005-AC-8")]
    pub const fn key_type(self) -> Option<KeyType> {
        match self {
            Self::Software => Some(KeyType::Ed25519),
            Self::YubikeyTouch | Self::YubikeyUv | Self::YubikeyNoTouch => Some(KeyType::Ed25519Sk),
            Self::MacosNative => None,
        }
    }
    /// Enrollment declaration; never derived from flags.
    pub const fn declared_class(self) -> AuthenticatorClass {
        match self {
            Self::Software => AuthenticatorClass::Software,
            Self::YubikeyTouch | Self::YubikeyUv | Self::YubikeyNoTouch => {
                AuthenticatorClass::YubikeyFido2
            }
            Self::MacosNative => AuthenticatorClass::MacosSeBiometric,
        }
    }
}
/// Per-signature flags, unknown distinct from observed zero.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Flags {
    /// Exact diagnostic byte; extra bits remain uninterpreted.
    pub raw: Option<u8>,
}
impl Flags {
    /// Parse only exact unambiguous OpenSSH diagnostic lines, never SSH formats.
    #[implements("FR-003-AC-3")]
    pub fn from_verify_stderr(stderr: &[u8]) -> Self {
        let Ok(text) = std::str::from_utf8(stderr) else {
            return Self::default();
        };
        let prefix = "debug2: sig_verify: signature details: counter = ";
        let mut records = text.lines().filter(|line| line.starts_with(prefix));
        let Some(line) = records.next() else {
            return Self::default();
        };
        if records.next().is_some() {
            return Self::default();
        }
        let value = flags_line(line.trim_end_matches('\r'));
        Self { raw: value }
    }
    /// Observed FIDO user presence; absent diagnostics remain unknown.
    pub fn user_present(self) -> Option<bool> {
        self.raw.map(|v| v & 1 != 0)
    }
    /// Observed FIDO user verification by PIN or biometric.
    pub fn user_verified(self) -> Option<bool> {
        self.raw.map(|v| v & 4 != 0)
    }
    /// EA-compatible gesture; raw flags retain the unknown/zero distinction.
    pub fn ea_gesture(self) -> &'static str {
        self.evidenced_gesture().as_str()
    }
    /// Shared gesture enum; the legacy and product adapters use the same bit mapping.
    pub fn evidenced_gesture(self) -> EvidencedGesture {
        match (self.user_present(), self.user_verified()) {
            (Some(true), Some(true)) => EvidencedGesture::DeviceTouchAndPin,
            (Some(true), _) => EvidencedGesture::DeviceTouch,
            _ => EvidencedGesture::None,
        }
    }
}
fn flags_line(line: &str) -> Option<u8> {
    let rest = line.strip_prefix("debug2: sig_verify: signature details: counter = ")?;
    let (counter, flags) = rest.split_once(", flags = 0x")?;
    if counter.is_empty()
        || !counter.bytes().all(|b| b.is_ascii_digit())
        || flags.is_empty()
        || flags.len() > 2
        || !flags.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    u8::from_str_radix(flags, 16).ok()
}
/// EA wire-compatible gesture evidence; and_pin means FIDO user verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidencedGesture {
    /// Presence and user verification by PIN or biometric.
    DeviceTouchAndPin,
    /// Presence without observed user verification.
    DeviceTouch,
    /// No established presence evidence.
    None,
}
/// EA wire-compatible gesture envelope for accepted verdicts.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct GestureEvidence {
    /// Signature-derived gesture, independent of any declared action.
    pub evidenced: EvidencedGesture,
}
impl GestureEvidence {
    /// Empty gesture evidence, preserving the existing EA wire spelling.
    pub const NONE: Self = Self {
        evidenced: EvidencedGesture::None,
    };
}
impl EvidencedGesture {
    /// Stable legacy wire spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeviceTouchAndPin => "device_touch_and_pin",
            Self::DeviceTouch => "device_touch",
            Self::None => "none",
        }
    }
    /// EA compatibility policy: first valid record wins; malformed records are skipped.
    #[implements("FR-003-AC-8")]
    pub fn from_verify_stderr(stderr: &[u8]) -> Self {
        let raw = String::from_utf8_lossy(stderr)
            .lines()
            .find_map(|line| flags_line(line.trim_end_matches('\r')));
        Flags { raw }.evidenced_gesture()
    }
}
/// EA-compatible accepted auxiliary verifier observation, independent fields.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SshVerificationObservation {
    /// Gesture from successful trust-verification stderr, independent of lookup.
    pub gesture: EvidencedGesture,
    /// Unique canonical fingerprint, absent for missing/ambiguous stdout.
    pub fingerprint: Option<String>,
}
impl SshVerificationObservation {
    /// Extract successful Git SSHSIG diagnostics, preserving legacy flags policy.
    #[implements("FR-003-AC-7", "FR-003-AC-8")]
    pub fn from_successful_output(stdout: &[u8], stderr: &[u8], principal: &str) -> Self {
        Self {
            gesture: EvidencedGesture::from_verify_stderr(stderr),
            fingerprint: successful_fingerprint(stdout, principal, "git"),
        }
    }
    /// A failed auxiliary trust-verifier run evidences neither gesture nor key.
    #[implements("FR-003-AC-8")]
    pub fn from_auxiliary_output(
        exit: Option<i32>,
        stdout: &[u8],
        stderr: &[u8],
        principal: &str,
    ) -> Self {
        if exit == Some(0) {
            Self::from_successful_output(stdout, stderr, principal)
        } else {
            Self {
                gesture: EvidencedGesture::None,
                fingerprint: None,
            }
        }
    }
}
/// Independent result of cryptographic and local identity verification.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Verification {
    /// check-novalidate success over original bytes and namespace.
    pub signature_valid: bool,
    /// Allowed-signers success AND exact expected fingerprint.
    pub principal_trusted: bool,
    /// Actual unique successful stdout record's fingerprint, when recognized.
    pub fingerprint: Option<String>,
    /// Independent signature flags; no counter replay inference.
    pub flags: Flags,
    /// Strict flags from successful trust-verification diagnostics, separately sourced.
    pub trust_flags: Flags,
    /// OpenSSH check-novalidate exit, null if terminated by signal.
    pub check_exit: Option<i32>,
    /// Raw check output, retained privately and never exported.
    pub check_stdout: String,
    /// Raw check diagnostics, independent from trust-verifier diagnostics.
    pub check_stderr: String,
    /// OpenSSH trust-verification exit.
    pub verify_exit: Option<i32>,
    /// Raw output retained only in private session data.
    pub verify_stdout: String,
    /// Raw diagnostics retained only in private session data.
    pub verify_stderr: String,
}
impl Verification {
    /// EA's auxiliary trust-verification policy, distinct from raw check flags.
    #[implements("FR-003-AC-8")]
    pub fn ea_observation(&self, principal: &str) -> SshVerificationObservation {
        SshVerificationObservation::from_auxiliary_output(
            self.verify_exit,
            self.verify_stdout.as_bytes(),
            self.verify_stderr.as_bytes(),
            principal,
        )
    }
}
/// Pinned executable and bounded noninteractive process policy.
#[derive(Clone, Debug)]
#[cfg(feature = "runtime")]
pub struct OpenSsh {
    path: PathBuf,
    timeout: Duration,
    output_limit: u64,
    deadline: Option<Instant>,
}
#[cfg(feature = "runtime")]
impl OpenSsh {
    /// Resolve one explicitly selected OpenSSH binary to an absolute path.
    #[implements("FR-005-AC-1")]
    pub fn new(path: &Path) -> Result<Self> {
        let path = std::fs::canonicalize(path).map_err(|_| {
            Error::new(
                ErrorCode::Unavailable,
                ErrorLayer::Tool,
                "selected ssh-keygen is unavailable",
            )
        })?;
        if !path.is_file() {
            return Err(Error::new(
                ErrorCode::Unavailable,
                ErrorLayer::Tool,
                "selected ssh-keygen is not a file",
            ));
        }
        Ok(Self {
            path,
            timeout: Duration::from_secs(15),
            output_limit: 1_048_576,
            deadline: None,
        })
    }
    /// Constrain noninteractive children for an embedding consumer or deterministic test.
    pub fn with_limits(mut self, timeout: Duration, output_limit: u64) -> Self {
        self.timeout = timeout;
        self.output_limit = output_limit;
        self
    }
    /// Clamp bounded noninteractive commands to a shared operation deadline.
    #[implements("FR-011-AC-5")]
    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }
    #[implements("FR-011-AC-5")]
    fn expired(&self, started: Instant) -> bool {
        started.elapsed() >= self.timeout || self.deadline.is_some_and(|end| Instant::now() >= end)
    }
    /// Exact executable selected for provenance.
    pub fn path(&self) -> &Path {
        &self.path
    }
    fn command(&self) -> Command {
        let mut command = Command::new(&self.path);
        command
            .env_remove("SSH_ASKPASS")
            .env("SSH_ASKPASS_REQUIRE", "never")
            .env_remove("SSH_SK_PROVIDER")
            .env_remove("SSH_SK_HELPER")
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("DISPLAY")
            .env("LC_ALL", "C")
            .env("TZ", "UTC");
        command
    }
    /// Capture the sibling ssh version (ssh-keygen has no version switch).
    pub fn version(&self) -> Result<String> {
        let ssh = self
            .path
            .with_file_name(if cfg!(windows) { "ssh.exe" } else { "ssh" });
        let mut command = Command::new(ssh);
        command.args(["-V"]).env("LC_ALL", "C");
        let (_, stdout, stderr) = self.capture(command)?;
        let text = if stderr.is_empty() { stdout } else { stderr };
        Ok(String::from_utf8_lossy(&text)
            .trim()
            .chars()
            .take(256)
            .collect())
    }
    /// Ask OpenSSH to fingerprint a public file, without reading private bytes.
    #[implements("FR-005-AC-3")]
    pub fn fingerprint(&self, public: &Path) -> Result<String> {
        self.try_fingerprint(public)?.ok_or_else(|| {
            Error::new(
                ErrorCode::Identity,
                ErrorLayer::Identity,
                "OpenSSH rejected the public identity",
            )
        })
    }
    /// `None` when the tool does not read the file as a public key. Output that
    /// names more or less than one fingerprint is an identity failure.
    #[implements("FR-005-AC-3", "FR-003-AC-12")]
    pub(crate) fn try_fingerprint(&self, public: &Path) -> Result<Option<String>> {
        let mut command = self.command();
        command.args(["-l", "-E", "sha256", "-f"]).arg(public);
        let (exit, stdout, _) = self.capture(command)?;
        if exit != Some(0) {
            return Ok(None);
        }
        let text = String::from_utf8_lossy(&stdout);
        let mut lines = text.lines();
        let fingerprint = lines.next().and_then(|line| line.split_whitespace().nth(1));
        match fingerprint {
            Some(value) if is_fingerprint(value) && lines.next().is_none() => {
                Ok(Some(value.to_owned()))
            }
            _ => Err(Error::new(
                ErrorCode::Identity,
                ErrorLayer::Identity,
                "OpenSSH public fingerprint is ambiguous",
            )),
        }
    }
    /// Observe whether this tool recognizes a key type, by asking it to generate
    /// one into a directory that does not exist. Writes no key, loads no FIDO
    /// provider and never prompts.
    #[implements("FR-005-AC-6")]
    pub fn key_type_support(&self, key_type: KeyType) -> Result<KeySupport> {
        let directory = tempfile::tempdir().map_err(Error::io_at(ErrorLayer::Tool))?;
        let command = self.probe_command(key_type, directory.path());
        let (exit, _, stderr) = self.capture(command)?;
        Ok(classify_probe(key_type, exit, &stderr))
    }
    #[implements("FR-005-AC-6")]
    fn probe_command(&self, key_type: KeyType, directory: &Path) -> Command {
        let absent = directory.join("absent");
        let mut command = self.command();
        command.args(["-q", "-t", key_type.keygen_name(), "-N", ""]);
        if key_type.is_security_key() {
            command
                .args(["-O", PROBE_OPTION, "-w"])
                .arg(absent.join("provider"));
        }
        command
            .arg("-f")
            .arg(absent.join("key"))
            .stdin(Stdio::null());
        command
    }
    /// Refuse as unavailable unless this tool is observed to support `key_type`.
    /// The failure names the missing capability and the selected tool path.
    #[implements("FR-005-AC-7", "FR-003-AC-12")]
    pub fn require_key_type(&self, key_type: KeyType) -> Result<()> {
        let name = key_type.keygen_name();
        let path = self.path.display();
        let message = match self.key_type_support(key_type)? {
            KeySupport::Supported => return Ok(()),
            KeySupport::Unsupported => {
                format!("selected ssh-keygen {path} does not support key type {name}")
            }
            KeySupport::Undetermined => {
                format!(
                    "selected ssh-keygen {path} gave no evidence of support for key type {name}"
                )
            }
        };
        let mut error = Error::new(ErrorCode::Unavailable, ErrorLayer::Tool, message);
        error.context.insert("capability".into(), name.into());
        error
            .context
            .insert("keygen".into(), self.path.display().to_string());
        Err(error)
    }
    /// Generate exactly one new key; the caller checkpoints before invoking it.
    #[implements("FR-005-AC-2", "FR-005-AC-7", "NFR-001-AC-2")]
    pub fn generate(
        &self,
        mode: SignerMode,
        key: &Path,
        prompt: PromptMode,
    ) -> Result<Option<i32>> {
        let Some(key_type) = mode.key_type() else {
            return Err(Error::new(
                ErrorCode::Unqualified,
                ErrorLayer::Provider,
                "native identity creation is unavailable; import an exact existing identity",
            ));
        };
        if std::fs::symlink_metadata(key).is_ok()
            || std::fs::symlink_metadata(key.with_extension("pub")).is_ok()
        {
            return Err(Error::new(
                ErrorCode::Artifact,
                ErrorLayer::Session,
                "key artifacts already exist; generation will not overwrite",
            ));
        }
        self.require_key_type(key_type)?;
        let command = self.generation_command(mode, key_type, key, prompt);
        self.run_signing(command, mode, prompt)
    }
    #[implements("FR-005-AC-2", "FR-005-AC-8")]
    fn generation_command(
        &self,
        mode: SignerMode,
        key_type: KeyType,
        key: &Path,
        prompt: PromptMode,
    ) -> Command {
        let mut command = self.command();
        command.args(["-q", "-t", key_type.keygen_name(), "-C", "signet"]);
        match mode {
            SignerMode::YubikeyUv => {
                command.args(["-O", "verify-required"]);
            }
            SignerMode::YubikeyNoTouch => {
                command.args(["-O", "no-touch-required"]);
            }
            SignerMode::Software | SignerMode::YubikeyTouch | SignerMode::MacosNative => {}
        }
        command.arg("-f").arg(key);
        if prompt == PromptMode::BatchFixture {
            command.args(["-N", ""]);
        }
        command
    }
    /// Sign immutable file bytes once. OpenSSH may only create a fresh .sig.
    #[implements("FR-003-AC-1", "FR-004-AC-2", "NFR-001-AC-2")]
    pub fn sign(
        &self,
        mode: SignerMode,
        key: &Path,
        payload: &Path,
        namespace: &str,
        prompt: PromptMode,
    ) -> Result<Option<i32>> {
        validate_atom(namespace)?;
        if std::fs::symlink_metadata(signature_path(payload)).is_ok() {
            return Err(Error::new(
                ErrorCode::Artifact,
                ErrorLayer::Session,
                "signature already exists; signing will not replay",
            ));
        }
        let mut command = self.command();
        command
            .args(["-Y", "sign", "-f"])
            .arg(key)
            .args(["-n", namespace]);
        if mode == SignerMode::MacosNative {
            if !cfg!(target_os = "macos") {
                return Err(Error::new(
                    ErrorCode::Unqualified,
                    ErrorLayer::Provider,
                    "native provider requires measured macOS route",
                ));
            }
            command.env("SSH_SK_PROVIDER", "/usr/lib/ssh-keychain.dylib");
        }
        if prompt == PromptMode::BatchFixture {
            command.args(["-P", ""]);
        }
        command.arg(payload);
        self.run_signing(command, mode, prompt)
    }
    #[implements("NFR-001-AC-2", "NFR-001-AC-3", "FR-011-AC-5")]
    fn run_signing(
        &self,
        mut command: Command,
        mode: SignerMode,
        prompt: PromptMode,
    ) -> Result<Option<i32>> {
        if self.expired(Instant::now()) {
            return Err(Error::new(
                ErrorCode::Timeout,
                ErrorLayer::Tool,
                "OpenSSH operation deadline expired before start",
            ));
        }
        match prompt {
            PromptMode::LocalTerminal => {
                if !std::io::stdin().is_terminal()
                    || !std::io::stdout().is_terminal()
                    || !std::io::stderr().is_terminal()
                {
                    return Err(Error::new(
                        ErrorCode::Terminal,
                        ErrorLayer::Terminal,
                        "secret prompts require a local terminal",
                    ));
                }
                command
                    .stdin(Stdio::inherit())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit());
            }
            PromptMode::BatchFixture => {
                if mode != SignerMode::Software {
                    return Err(Error::new(
                        ErrorCode::Unqualified,
                        ErrorLayer::Terminal,
                        "batch mode is limited to unencrypted software fixtures",
                    ));
                }
                command
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
            }
        }
        let mut child = ReapedChild(command.spawn().map_err(|_| {
            Error::new(
                ErrorCode::Unavailable,
                ErrorLayer::Tool,
                "OpenSSH signing command could not start",
            )
        })?);
        let status = if prompt == PromptMode::BatchFixture {
            let started = Instant::now();
            loop {
                if self.expired(started) {
                    return Err(Error::new(
                        ErrorCode::Timeout,
                        ErrorLayer::Tool,
                        "OpenSSH batch operation exceeded its deadline",
                    ));
                }
                if let Some(status) = child.0.try_wait().map_err(Error::io_at(ErrorLayer::Tool))? {
                    break status;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        } else {
            child.0.wait().map_err(Error::io_at(ErrorLayer::Tool))?
        };
        Ok(status.code())
    }
    /// Raw reusable EA migration seam; no SSH key/signature/certificate parser.
    ///
    /// `expected_key_type` must come from trusted local configuration, never from
    /// the signature. When given, a tool not observed to support it is refused as
    /// unavailable before any verification command; every later failure is a
    /// verification result.
    #[implements(
        "FR-003-AC-1",
        "FR-003-AC-2",
        "FR-003-AC-4",
        "FR-003-AC-6",
        "FR-003-AC-12"
    )]
    pub fn verify_raw(
        &self,
        payload: &[u8],
        signature: &[u8],
        namespace: &str,
        principal: &str,
        expected_fingerprint: &str,
        expected_key_type: Option<KeyType>,
        allowed_signers: &[u8],
    ) -> Result<Verification> {
        if !is_fingerprint(expected_fingerprint) {
            return Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Identity,
                "invalid expected fingerprint",
            ));
        }
        if let Some(key_type) = expected_key_type {
            self.require_key_type(key_type)?;
        }
        let mut observation =
            self.observe_raw(payload, signature, namespace, principal, allowed_signers)?;
        observation.principal_trusted &=
            observation.fingerprint.as_deref() == Some(expected_fingerprint);
        Ok(observation)
    }
    /// Observe original SSHSIG bytes without requiring an expected key identity.
    ///
    /// Trust-verifier success and diagnostic flags remain independent of stdout
    /// fingerprint lookup. Product callers use `verify_raw` for exact-key matching.
    #[implements("FR-003-AC-6", "FR-003-AC-7", "FR-003-AC-8")]
    pub fn observe_raw(
        &self,
        payload: &[u8],
        signature: &[u8],
        namespace: &str,
        principal: &str,
        allowed_signers: &[u8],
    ) -> Result<Verification> {
        for argument in [namespace, principal] {
            if argument.is_empty()
                || argument.len() > crate::statement::MAX_INPUT
                || argument.contains('\0')
            {
                return Err(Error::new(
                    ErrorCode::Invalid,
                    ErrorLayer::Request,
                    "raw verification arguments must be nonempty, NUL-free and bounded",
                ));
            }
        }
        if payload.len() > crate::statement::MAX_INPUT
            || signature.len() > 65536
            || allowed_signers.len() > crate::statement::MAX_INPUT
        {
            return Err(Error::new(
                ErrorCode::Oversized,
                ErrorLayer::Request,
                "verification input exceeds protocol bounds",
            ));
        }
        let directory = tempfile::tempdir().map_err(Error::io_at(ErrorLayer::Tool))?;
        let message = directory.path().join("payload");
        let sig = directory.path().join("signature");
        let policy = directory.path().join("allowed-signers");
        crate::session::write_new(&message, payload, ErrorLayer::Tool)?;
        crate::session::write_new(&sig, signature, ErrorLayer::Tool)?;
        crate::session::write_new(&policy, allowed_signers, ErrorLayer::Tool)?;
        let mut check = self.command();
        check
            .args(["-Y", "check-novalidate", "-vv", "-n", namespace, "-s"])
            .arg(&sig)
            .stdin(File::open(&message).map_err(Error::io_at(ErrorLayer::Tool))?);
        let (check_exit, check_stdout, check_stderr) = self.capture(check)?;
        let mut verify = self.command();
        verify
            .args(["-Y", "verify", "-vv", "-f"])
            .arg(policy)
            .args(["-I", principal, "-n", namespace, "-s"])
            .arg(sig)
            .stdin(File::open(message).map_err(Error::io_at(ErrorLayer::Tool))?);
        let (verify_exit, stdout, stderr) = self.capture(verify)?;
        let fingerprint = if verify_exit == Some(0) {
            successful_fingerprint(&stdout, principal, namespace)
        } else {
            None
        };
        let signature_valid = check_exit == Some(0);
        Ok(Verification {
            signature_valid,
            principal_trusted: signature_valid && verify_exit == Some(0),
            fingerprint,
            flags: if signature_valid {
                Flags::from_verify_stderr(&check_stderr)
            } else {
                Flags::default()
            },
            trust_flags: if verify_exit == Some(0) {
                Flags::from_verify_stderr(&stderr)
            } else {
                Flags::default()
            },
            check_exit,
            check_stdout: String::from_utf8_lossy(&check_stdout).into_owned(),
            check_stderr: String::from_utf8_lossy(&check_stderr).into_owned(),
            verify_exit,
            verify_stdout: String::from_utf8_lossy(&stdout).into_owned(),
            verify_stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }
    #[implements("FR-003-AC-5", "FR-011-AC-5")]
    fn capture(&self, mut command: Command) -> Result<(Option<i32>, Vec<u8>, Vec<u8>)> {
        if self.expired(Instant::now()) {
            return Err(Error::new(
                ErrorCode::Timeout,
                ErrorLayer::Tool,
                "OpenSSH operation deadline expired before start",
            ));
        }
        let storage = Error::io_at(ErrorLayer::Tool);
        let mut stdout = tempfile::tempfile().map_err(&storage)?;
        let mut stderr = tempfile::tempfile().map_err(&storage)?;
        command
            .stdout(stdout.try_clone().map_err(&storage)?)
            .stderr(stderr.try_clone().map_err(&storage)?);
        let mut child = ReapedChild(command.spawn().map_err(|_| {
            Error::new(
                ErrorCode::Unavailable,
                ErrorLayer::Tool,
                "OpenSSH command could not start",
            )
        })?);
        let started = Instant::now();
        let status = loop {
            let oversized = stdout.metadata().map_err(&storage)?.len() > self.output_limit
                || stderr.metadata().map_err(&storage)?.len() > self.output_limit;
            if oversized || self.expired(started) {
                return Err(Error::new(
                    if oversized {
                        ErrorCode::Oversized
                    } else {
                        ErrorCode::Timeout
                    },
                    ErrorLayer::Tool,
                    "OpenSSH verification exceeded its bound",
                ));
            }
            if let Some(status) = child.0.try_wait().map_err(&storage)? {
                break status;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        if stdout.metadata().map_err(&storage)?.len() > self.output_limit
            || stderr.metadata().map_err(&storage)?.len() > self.output_limit
        {
            return Err(Error::new(
                ErrorCode::Oversized,
                ErrorLayer::Tool,
                "OpenSSH output exceeds its bound",
            ));
        }
        stdout.rewind().map_err(&storage)?;
        stderr.rewind().map_err(&storage)?;
        let mut out = Vec::new();
        let mut err = Vec::new();
        stdout.read_to_end(&mut out).map_err(&storage)?;
        stderr.read_to_end(&mut err).map_err(&storage)?;
        Ok((status.code(), out, err))
    }
}
/// Every error path terminates and reaps a live child before returning.
#[cfg(feature = "runtime")]
struct ReapedChild(Child);
#[cfg(feature = "runtime")]
impl Drop for ReapedChild {
    #[implements("NFR-001-AC-3", "FR-003-AC-5")]
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

#[cfg(all(test, unix, feature = "runtime"))]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use ix_trace_rs::trace;

    use super::{classify_probe, KeySupport, KeyType, OpenSsh, PromptMode, SignerMode};
    use crate::ErrorCode;

    #[test]
    #[trace("FR-005-AC-8", "FR-005-AC-2")]
    fn every_generation_command_names_its_key_type_with_dash_t() {
        // Only the built arguments are inspected, so any existing file serves.
        let tool = OpenSsh::new(&std::env::current_exe().unwrap()).unwrap();
        for (mode, name) in [
            (SignerMode::Software, "ed25519"),
            (SignerMode::YubikeyTouch, "ed25519-sk"),
            (SignerMode::YubikeyUv, "ed25519-sk"),
            (SignerMode::YubikeyNoTouch, "ed25519-sk"),
        ] {
            for prompt in [PromptMode::LocalTerminal, PromptMode::BatchFixture] {
                let command = tool.generation_command(
                    mode,
                    mode.key_type().unwrap(),
                    std::path::Path::new("key"),
                    prompt,
                );
                let arguments: Vec<_> = command.get_args().collect();
                assert!(
                    arguments.windows(2).any(|pair| pair == ["-t", name]),
                    "{mode:?} must select {name} explicitly: {arguments:?}"
                );
            }
        }
        assert_eq!(SignerMode::MacosNative.key_type(), None);
    }

    #[test]
    #[trace("FR-005-AC-6")]
    fn probe_support_needs_positive_evidence_from_the_tool() {
        let option =
            b"Option \"signet-probe\" is unsupported for FIDO authenticator enrollment\r\n";
        let saving = b"Saving key \"/x/absent/key\" failed: No such file or directory\n";
        for (key_type, exit, stderr, expected) in [
            (
                KeyType::Ed25519Sk,
                Some(255),
                option.as_slice(),
                KeySupport::Supported,
            ),
            (
                KeyType::Mldsa44Ed25519,
                Some(1),
                saving.as_slice(),
                KeySupport::Supported,
            ),
            (
                KeyType::Ecdsa384Sk,
                Some(255),
                b"unknown key type ecdsa384-sk\n".as_slice(),
                KeySupport::Unsupported,
            ),
            // Evidence for the other family of types does not count.
            (
                KeyType::Ed25519Sk,
                Some(1),
                saving.as_slice(),
                KeySupport::Undetermined,
            ),
            (
                KeyType::Ed25519,
                Some(255),
                option.as_slice(),
                KeySupport::Undetermined,
            ),
            (
                KeyType::Ed25519,
                Some(0),
                saving.as_slice(),
                KeySupport::Undetermined,
            ),
            (
                KeyType::Ed25519,
                None,
                saving.as_slice(),
                KeySupport::Undetermined,
            ),
            (
                KeyType::Ed25519,
                Some(1),
                b"".as_slice(),
                KeySupport::Undetermined,
            ),
        ] {
            assert_eq!(
                classify_probe(key_type, exit, stderr),
                expected,
                "{key_type:?} {exit:?} {}",
                String::from_utf8_lossy(stderr)
            );
        }
    }

    #[test]
    #[trace("FR-005-AC-6")]
    fn probes_leave_nothing_behind_and_name_no_loadable_provider() {
        let Ok(tool) = OpenSsh::new(std::path::Path::new("/usr/bin/ssh-keygen")) else {
            eprintln!("unavailable: no /usr/bin/ssh-keygen");
            return;
        };
        for &key_type in KeyType::ALL {
            // RSA generation is slow and no product path probes it.
            if key_type == KeyType::Rsa {
                continue;
            }
            let directory = tempfile::tempdir().unwrap();
            let command = tool.probe_command(key_type, directory.path());
            let arguments: Vec<_> = command.get_args().collect();
            if key_type.is_security_key() {
                let provider = directory.path().join("absent/provider");
                assert!(arguments
                    .windows(2)
                    .any(|pair| pair == ["-O", "signet-probe"]));
                assert!(arguments
                    .windows(2)
                    .any(|pair| pair[0] == "-w" && pair[1] == provider.as_os_str()));
            }
            tool.capture(command).unwrap();
            assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
        }
    }

    #[test]
    #[trace("NFR-001-AC-3", "FR-003-AC-5")]
    fn delayed_child_is_alive_before_timeout_and_gone_after_reaping() {
        const SOCKET_ENV: &str = "SIGNET_DELAYED_TEST_CHILD_SOCKET";
        if let Some(path) = std::env::var_os(SOCKET_ENV) {
            let mut control = UnixStream::connect(path).unwrap();
            writeln!(control, "{}", std::process::id()).unwrap();
            let mut release = [0u8; 1];
            let _ = control.read_exact(&mut release);
            return;
        }
        for batch in [true, false] {
            let directory = tempfile::tempdir().unwrap();
            let socket = directory.path().join("started.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            listener.set_nonblocking(true).unwrap();
            let executable = std::env::current_exe().unwrap();
            let tool = OpenSsh::new(&executable)
                .unwrap()
                .with_limits(Duration::from_secs(3), 4096);
            let mut command = Command::new(executable);
            command
                .args([
                    "--exact",
                    "openssh::tests::delayed_child_is_alive_before_timeout_and_gone_after_reaping",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(SOCKET_ENV, &socket);
            let worker = std::thread::spawn(move || {
                if batch {
                    tool.run_signing(command, SignerMode::Software, PromptMode::BatchFixture)
                } else {
                    tool.capture(command).map(|(exit, _, _)| exit)
                }
            });
            let handshake_deadline = Instant::now() + Duration::from_secs(2);
            let mut control = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            Instant::now() < handshake_deadline,
                            "delayed child did not establish its start handshake"
                        );
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("start handshake failed: {error}"),
                }
            };
            control
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut line = String::new();
            BufReader::new(&mut control).read_line(&mut line).unwrap();
            let pid = line.trim().parse::<u32>().unwrap();
            let exists = || {
                Command::new("/bin/kill")
                    .args(["-0", &pid.to_string()])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .unwrap()
                    .success()
            };
            assert!(
                exists(),
                "start handshake did not identify a live delayed child"
            );
            assert_eq!(worker.join().unwrap().unwrap_err().code, ErrorCode::Timeout);
            assert!(
                !exists(),
                "timed-out child is still running or remains an unreaped zombie"
            );
            drop(control);
        }
    }
}
/// Filename OpenSSH uses for a signature, without guessing a replacement suffix.
#[cfg(feature = "runtime")]
pub fn signature_path(payload: &Path) -> PathBuf {
    let mut value = payload.as_os_str().to_owned();
    value.push(".sig");
    PathBuf::from(value)
}
/// Unique successful stdout fingerprint, generalized from EA's git-only observer.
#[implements("FR-003-AC-2", "FR-003-AC-11")]
pub fn successful_fingerprint(stdout: &[u8], principal: &str, namespace: &str) -> Option<String> {
    let text = std::str::from_utf8(stdout).ok()?;
    let mut records = text.lines().filter(|line| line.starts_with("Good "));
    let record = records.next()?;
    if records.next().is_some() {
        return None;
    }
    let prefix = format!("Good \"{namespace}\" signature for {principal} with ");
    let (algorithm, fingerprint) = record.strip_prefix(&prefix)?.split_once(" key ")?;
    let known = KeyType::ALL
        .iter()
        .any(|key_type| key_type.verify_names().contains(&algorithm));
    if !known || !is_fingerprint(fingerprint) {
        return None;
    }
    Some(fingerprint.to_owned())
}
