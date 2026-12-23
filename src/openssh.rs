// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! OpenSSH owns keys, SSHSIG and certificates. Observation algorithm extracted
//! from EA signature_verify / signature_verify_host; consumer migration is separate.
#[cfg(feature = "runtime")]
use std::{
    borrow::Cow,
    ffi::OsString,
    fs::File,
    io::{Read, Seek},
    path::{Component, Path, PathBuf, Prefix},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};

use crate::authenticator::is_ssh_sha256_fingerprint as is_fingerprint;
#[cfg(feature = "runtime")]
use crate::capability::{Recognized, SignerCapability, PROBE_OPTION};
#[cfg(feature = "runtime")]
use crate::keys::SignerMode;
use crate::keys::{KeyType, Observed};
#[cfg(feature = "runtime")]
use crate::statement::validate_atom;
#[cfg(feature = "runtime")]
use crate::{Error, ErrorCode, ErrorLayer, Result};

pub use crate::authenticator::AuthenticatorClass;

/// The form of `path` that an OpenSSH child can open.
///
/// On Windows a resolved path starts with `\\?\`, which OpenSSH does not
/// open. The ordinary form is used only where Windows reads it as the same
/// path, which it does not for a device name or a name ending in a dot.
#[cfg(feature = "runtime")]
#[implements("FR-018-AC-21")]
pub(crate) fn child_path(path: &Path) -> Cow<'_, Path> {
    let mut parts = path.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return Cow::Borrowed(path);
    };
    let mut plain = match prefix.kind() {
        Prefix::VerbatimDisk(drive) => PathBuf::from(format!("{}:", char::from(drive))),
        Prefix::VerbatimUNC(server, share) => {
            let mut root = OsString::from(r"\\");
            root.push(server);
            root.push(r"\");
            root.push(share);
            PathBuf::from(root)
        }
        _ => return Cow::Borrowed(path),
    };
    plain.push(parts.as_path());
    match std::path::absolute(&plain) {
        Ok(read) if read == plain => Cow::Owned(plain),
        _ => Cow::Borrowed(path),
    }
}
/// The key one generation or signature uses.
#[cfg(feature = "runtime")]
#[derive(Clone, Copy, Debug)]
pub struct KeyUse<'a> {
    /// Declared signer mode.
    pub mode: SignerMode,
    /// Planned or enrolled key type.
    pub key_type: KeyType,
    /// Private key handle or generation destination.
    pub handle: &'a Path,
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
    wait_limit: Duration,
    /// Routes a unit test declares capable without a provider.
    #[cfg(test)]
    pub(crate) granted: Vec<(KeyType, crate::keys::SignerMode)>,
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
            wait_limit: Duration::from_secs(120),
            #[cfg(test)]
            granted: Vec::new(),
        })
    }
    /// Constrain noninteractive children for an embedding consumer or deterministic test.
    pub fn with_limits(mut self, timeout: Duration, output_limit: u64) -> Self {
        self.timeout = timeout;
        self.output_limit = output_limit;
        self
    }
    /// How long a generation or signing child may take, 120 seconds unless set.
    /// Zero refuses before any child.
    #[implements("NFR-001-AC-3")]
    pub fn with_wait_limit(mut self, wait_limit: Duration) -> Self {
        self.wait_limit = wait_limit;
        self
    }
    /// The instant an interactive child started now must have ended by, no later
    /// than `window` from now and than the shared deadline.
    #[implements("NFR-001-AC-3", "FR-004-AC-15")]
    pub(crate) fn attempt_deadline(&self, window: Option<Duration>) -> Result<Instant> {
        if self.wait_limit.is_zero() {
            return Err(Error::new(
                ErrorCode::Terminal,
                ErrorLayer::Terminal,
                "the wait limit is zero; no attempt can be made",
            ));
        }
        let wait = window.map_or(self.wait_limit, |window| window.min(self.wait_limit));
        let now = Instant::now();
        let end = now.checked_add(wait).unwrap_or(now);
        Ok(self.deadline.map_or(end, |deadline| deadline.min(end)))
    }
    /// Clamp bounded noninteractive commands to a shared operation deadline.
    #[implements("FR-011-AC-5")]
    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }
    #[implements("FR-011-AC-5")]
    pub(crate) fn deadline_passed(&self) -> bool {
        self.deadline.is_some_and(|end| Instant::now() >= end)
    }
    #[implements("FR-011-AC-5")]
    pub(crate) fn expired(&self, started: Instant) -> bool {
        started.elapsed() >= self.timeout || self.deadline.is_some_and(|end| Instant::now() >= end)
    }
    /// Exact executable selected for provenance.
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub(crate) fn command(&self) -> Command {
        self.environment(Command::new(&self.path))
    }
    /// The environment every OpenSSH child gets: nothing ambient selects a
    /// prompt program, provider, helper or agent.
    #[implements("FR-005-AC-11")]
    pub(crate) fn environment(&self, mut command: Command) -> Command {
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
        Ok(self.listing(public)?.map(|(fingerprint, _)| fingerprint))
    }
    /// The key type and fingerprint the tool reads from a public key file.
    #[implements("FR-015-AC-4", "FR-013-AC-1", "FR-005-AC-3")]
    pub fn observe_public_key(
        &self,
        public: &Path,
    ) -> Result<(Observed<KeyType>, Observed<String>)> {
        let refused = |message| Error::new(ErrorCode::Identity, ErrorLayer::Identity, message);
        let (fingerprint, name) = self
            .listing(public)?
            .ok_or_else(|| refused("OpenSSH rejected the public identity"))?;
        let key_type = KeyType::from_verify_name(&name)
            .ok_or_else(|| refused("OpenSSH named a key type Signet does not know"))?;
        Ok((Observed::new(key_type), Observed::new(fingerprint)))
    }
    /// Fingerprint and type name of the one line `-l` prints for a public file.
    fn listing(&self, public: &Path) -> Result<Option<(String, String)>> {
        let mut command = self.command();
        command
            .args(["-l", "-E", "sha256", "-f"])
            .arg(child_path(public).as_os_str());
        let (exit, stdout, _) = self.capture(command)?;
        if exit != Some(0) {
            return Ok(None);
        }
        let text = String::from_utf8_lossy(&stdout);
        let mut lines = text.lines();
        let line = lines.next().unwrap_or_default();
        // `<bits> <fingerprint> <comment> (<TYPE>)`; the comment may hold spaces.
        let fingerprint = line.split_whitespace().nth(1);
        let name = line
            .rsplit_once('(')
            .and_then(|(_, tail)| tail.strip_suffix(')'));
        match (fingerprint, name) {
            (Some(fingerprint), Some(name))
                if is_fingerprint(fingerprint) && lines.next().is_none() =>
            {
                Ok(Some((fingerprint.to_owned(), name.to_owned())))
            }
            _ => Err(Error::new(
                ErrorCode::Identity,
                ErrorLayer::Identity,
                "OpenSSH public fingerprint is ambiguous",
            )),
        }
    }
    /// Whether a private key file refuses to open with an empty passphrase.
    /// Never prompts and never reads the file itself.
    #[implements("NFR-001-AC-2")]
    pub(crate) fn passphrase_protected(&self, handle: &Path) -> Result<bool> {
        let mut command = self.command();
        command
            .args(["-y", "-P", "", "-f"])
            .arg(child_path(handle).as_os_str());
        command.stdin(Stdio::null());
        let (exit, _, stderr) = self.capture(command)?;
        if exit == Some(0) {
            Ok(false)
        } else if String::from_utf8_lossy(&stderr).contains("incorrect passphrase") {
            Ok(true)
        } else {
            Err(Error::new(
                ErrorCode::Identity,
                ErrorLayer::Identity,
                "OpenSSH could not open the generated key file",
            ))
        }
    }
    #[implements("FR-005-AC-6")]
    pub(crate) fn probe_command(&self, key_type: KeyType, directory: &Path) -> Command {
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
    /// The one command that generates a new key. It is only built: Signet runs
    /// it with the local terminal after saving its checkpoint.
    #[implements(
        "FR-005-AC-2",
        "FR-005-AC-7",
        "FR-005-AC-8",
        "FR-005-AC-12",
        "FR-018-AC-3"
    )]
    pub fn generation_command(
        &self,
        capability: &SignerCapability,
        key: KeyUse<'_>,
    ) -> Result<Command> {
        if key.mode == SignerMode::MacosNative || key.mode.platform_key() {
            return Err(Error::new(
                ErrorCode::Unqualified,
                ErrorLayer::Provider,
                "native identity creation is unavailable; import an exact existing identity",
            ));
        }
        capability.check(self, key.mode, key.key_type)?;
        let mut public = key.handle.as_os_str().to_owned();
        public.push(".pub");
        if std::fs::symlink_metadata(key.handle).is_ok()
            || std::fs::symlink_metadata(public).is_ok()
        {
            return Err(Error::new(
                ErrorCode::Artifact,
                ErrorLayer::Session,
                "key artifacts already exist; generation will not overwrite",
            ));
        }
        let mut command = self.generation_arguments(key.mode, key.key_type, key.handle);
        capability.provide(&mut command);
        Ok(command)
    }
    fn generation_arguments(&self, mode: SignerMode, key_type: KeyType, key: &Path) -> Command {
        let mut command = self.command();
        command.args(["-q", "-t", key_type.keygen_name(), "-C", "signet"]);
        match mode {
            SignerMode::YubikeyUv => {
                command.args(["-O", "verify-required"]);
            }
            SignerMode::YubikeyNoTouch => {
                command.args(["-O", "no-touch-required"]);
            }
            SignerMode::Software
            | SignerMode::YubikeyTouch
            | SignerMode::MacosNative
            | SignerMode::LinuxFingerprint
            | SignerMode::WindowsHello => {}
        }
        command.arg("-f").arg(child_path(key).as_os_str());
        command
    }
    /// The one command that signs immutable file bytes into a fresh `.sig`.
    #[implements("FR-003-AC-1", "FR-004-AC-2", "FR-005-AC-12", "FR-018-AC-3")]
    pub fn signing_command(
        &self,
        capability: &SignerCapability,
        key: KeyUse<'_>,
        payload: &Path,
        namespace: &str,
    ) -> Result<Command> {
        if key.mode.platform_key() {
            return Err(Error::new(
                ErrorCode::Unqualified,
                ErrorLayer::Provider,
                "Platform keys require native dispatch",
            ));
        }
        capability.check(self, key.mode, key.key_type)?;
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
            .arg(child_path(key.handle).as_os_str())
            .args(["-n", namespace]);
        capability.provide(&mut command);
        command.arg(child_path(payload).as_os_str());
        Ok(command)
    }
    /// Raw reusable EA migration seam; no SSH key/signature/certificate parser.
    ///
    /// `expected` is proof that this tool recognizes the expected key type, which
    /// must come from trusted local configuration, never from the signature.
    /// [`OpenSsh::recognize`] refuses an incapable tool as unavailable before any
    /// verification command, so a failure here is a verification result.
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
        expected: &Recognized,
        allowed_signers: &[u8],
    ) -> Result<Verification> {
        if !is_fingerprint(expected_fingerprint) {
            return Err(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Identity,
                "invalid expected fingerprint",
            ));
        }
        if expected.keygen() != self.path() {
            return Err(Error::new(
                ErrorCode::Unavailable,
                ErrorLayer::Tool,
                "key type was recognized by another tool",
            ));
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
    /// fingerprint lookup. Use `verify_raw` for exact-key matching.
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
    #[implements("FR-003-AC-5", "FR-011-AC-5", "FR-018-AC-5")]
    pub(crate) fn capture(&self, mut command: Command) -> Result<(Option<i32>, Vec<u8>, Vec<u8>)> {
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
        #[cfg(windows)]
        let (child, _job) = signet_win32::console::spawn(&mut command).map_err(&storage)?;
        #[cfg(windows)]
        let mut child = ReapedChild(child);
        #[cfg(not(windows))]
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

    use super::{KeyType, OpenSsh, SignerMode};
    use crate::ErrorCode;

    #[test]
    #[trace("FR-005-AC-8", "FR-005-AC-2")]
    fn every_generation_command_names_its_key_type_with_dash_t() {
        // Only the built arguments are inspected, so any existing file serves.
        let tool = OpenSsh::new(&std::env::current_exe().unwrap()).unwrap();
        for (mode, key_type) in [
            (SignerMode::Software, KeyType::Ed25519),
            (SignerMode::YubikeyTouch, KeyType::Ed25519Sk),
            (SignerMode::YubikeyUv, KeyType::Ed25519Sk),
            (SignerMode::YubikeyNoTouch, KeyType::EcdsaSk),
        ] {
            let name = key_type.keygen_name();
            let command = tool.generation_arguments(mode, key_type, std::path::Path::new("key"));
            let arguments: Vec<_> = command.get_args().collect();
            assert!(
                arguments.windows(2).any(|pair| pair == ["-t", name]),
                "{mode:?} must select {name} explicitly: {arguments:?}"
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
        for interactive in [true, false] {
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
                if interactive {
                    let deadline = Instant::now() + Duration::from_secs(3);
                    let outcome = crate::attempt::run(command, deadline, std::io::sink());
                    outcome.refusal().code
                } else {
                    tool.capture(command).unwrap_err().code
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
            assert_eq!(worker.join().unwrap(), ErrorCode::Timeout);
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
    VerifyRecord::parse(stdout, principal, namespace).map(|record| record.fingerprint.get().clone())
}
/// The key a successful principal-bound `-Y verify` run names, whether that is
/// the run itself or the record git reports for a commit signature (`%GG`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifyRecord {
    key_type: Observed<KeyType>,
    fingerprint: Observed<String>,
}
impl VerifyRecord {
    /// Read the standard output of a verify run that succeeded; the caller
    /// establishes success from the exit status (for `%GG`, git's `%G?`).
    #[implements("FR-003-AC-11", "FR-003-AC-15")]
    pub fn parse(stdout: &[u8], principal: &str, namespace: &str) -> Option<Self> {
        let prefix = format!("Good \"{namespace}\" signature for {principal} with ");
        let (key_type, fingerprint) = signing_key(stdout, &prefix)?;
        Some(Self {
            key_type: Observed::new(key_type),
            fingerprint: Observed::new(fingerprint.to_owned()),
        })
    }
    /// The key type the trust record names, not the observed key type of
    /// FR-017-AC-3, which comes from the check record.
    pub const fn key_type(&self) -> Observed<KeyType> {
        self.key_type
    }
    /// Observed key fingerprint.
    pub const fn fingerprint(&self) -> &Observed<String> {
        &self.fingerprint
    }
}
/// The key of the one successful record that starts with `prefix`; a second
/// success line of any form makes the output ambiguous.
fn signing_key<'output>(stdout: &'output [u8], prefix: &str) -> Option<(KeyType, &'output str)> {
    let text = std::str::from_utf8(stdout).ok()?;
    let mut records = text.lines().filter(|line| line.starts_with("Good "));
    let record = records.next()?;
    if records.next().is_some() {
        return None;
    }
    let (name, fingerprint) = record.strip_prefix(prefix)?.split_once(" key ")?;
    let key_type = KeyType::from_verify_name(name)?;
    is_fingerprint(fingerprint).then_some((key_type, fingerprint))
}
/// The key a successful `-Y check-novalidate` run names, trusted or not. Its
/// key type and fingerprint are the observed ones of that signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckRecord {
    key_type: Observed<KeyType>,
    fingerprint: Observed<String>,
}
impl CheckRecord {
    /// Read the standard output of a check run that exited successfully.
    #[implements("FR-003-AC-11")]
    pub fn parse(stdout: &[u8], namespace: &str) -> Option<Self> {
        let prefix = format!("Good \"{namespace}\" signature with ");
        let (key_type, fingerprint) = signing_key(stdout, &prefix)?;
        Some(Self {
            key_type: Observed::new(key_type),
            fingerprint: Observed::new(fingerprint.to_owned()),
        })
    }
    /// Observed key type.
    pub const fn key_type(&self) -> Observed<KeyType> {
        self.key_type
    }
    /// Observed key fingerprint.
    pub const fn fingerprint(&self) -> &Observed<String> {
        &self.fingerprint
    }
}

#[cfg(all(test, windows, feature = "runtime"))]
mod windows_tests {
    use std::path::{Path, PathBuf};

    use ix_trace_rs::trace;

    use super::{child_path, OpenSsh};
    use crate::keys::KeyType;

    /// PM-302: the resolved form that `canonicalize` returns.
    #[test]
    #[trace("FR-018-AC-21")]
    fn openssh_reads_a_generated_key_by_its_resolved_path() {
        let system = std::env::var_os("SystemRoot").unwrap();
        let keygen = PathBuf::from(system).join(r"System32\OpenSSH\ssh-keygen.exe");
        let tool = OpenSsh::new(&keygen).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let key = directory.path().join("key");
        let mut command = tool.command();
        command
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key);
        assert_eq!(tool.capture(command).unwrap().0, Some(0));
        let [handle, public] = [key, directory.path().join("key.pub")]
            .map(|path| std::fs::canonicalize(path).unwrap());
        assert!(public.to_string_lossy().starts_with(r"\\?\"));
        let (key_type, _) = tool.observe_public_key(&public).unwrap();
        assert_eq!(*key_type.get(), KeyType::Ed25519);
        assert!(!tool.passphrase_protected(&handle).unwrap());
    }

    #[test]
    #[trace("FR-018-AC-21")]
    fn only_a_path_with_an_equal_ordinary_form_is_changed() {
        for (path, given) in [
            (r"\\?\C:\a b\key", r"C:\a b\key"),
            (r"\\?\UNC\host\share\key", r"\\host\share\key"),
            (r"C:\a\key", r"C:\a\key"),
            (r"a\key", r"a\key"),
            (r"\\?\C:\a.\key", r"\\?\C:\a.\key"),
            (r"\\?\C:\a\key ", r"\\?\C:\a\key "),
            (r"\\.\pipe\key", r"\\.\pipe\key"),
        ] {
            assert_eq!(child_path(Path::new(path)).as_os_str(), given, "{path}");
        }
    }
}
