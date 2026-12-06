// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! OpenSSH owns keys, SSHSIG and certificates. Observation algorithm extracted
//! from EA signature_verify / signature_verify_host; consumer migration is separate.
use std::fs::File;
use std::io::{IsTerminal, Read, Seek};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};

use crate::statement::{is_fingerprint, validate_atom};
use crate::{Error, ErrorCode, Result};

/// Available OpenSSH signing routes; these are declarations, not attestations.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, clap::ValueEnum)]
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
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PromptMode {
    /// Exclusive inherited local terminal; no transcript or secret collection.
    LocalTerminal,
    /// Explicit unencrypted software fixtures only; never a device prompt.
    BatchFixture,
}
/// Declared class, kept separate from signature observations.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthenticatorClass {
    /// Software key, no hardware claim.
    Software,
    /// Operator-declared YubiKey FIDO2.
    YubikeyFido2,
    /// Operator-declared native macOS Secure Enclave route.
    MacosSeBiometric,
}
impl SignerMode {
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
        let value = line
            .trim_end_matches('\r')
            .strip_prefix(prefix)
            .and_then(|rest| {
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
            });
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
        match (self.user_present(), self.user_verified()) {
            (Some(true), Some(true)) => "device_touch_and_pin",
            (Some(true), _) => "device_touch",
            _ => "none",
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
    /// OpenSSH check-novalidate exit, null if terminated by signal.
    pub check_exit: Option<i32>,
    /// OpenSSH trust-verification exit.
    pub verify_exit: Option<i32>,
    /// Raw output retained only in private session data.
    pub verify_stdout: String,
    /// Raw diagnostics retained only in private session data.
    pub verify_stderr: String,
}
/// Pinned executable and bounded noninteractive process policy.
#[derive(Clone, Debug)]
pub struct OpenSsh {
    path: PathBuf,
    timeout: Duration,
    output_limit: u64,
}
impl OpenSsh {
    /// Resolve one explicitly selected OpenSSH binary to an absolute path.
    #[implements("FR-005-AC-1")]
    pub fn new(path: &Path) -> Result<Self> {
        let path = std::fs::canonicalize(path).map_err(|_| {
            Error::new(ErrorCode::Unavailable, "selected ssh-keygen is unavailable")
        })?;
        if !path.is_file() {
            return Err(Error::new(
                ErrorCode::Unavailable,
                "selected ssh-keygen is not a file",
            ));
        }
        Ok(Self {
            path,
            timeout: Duration::from_secs(15),
            output_limit: 1_048_576,
        })
    }
    /// Constrain noninteractive children for an embedding consumer or deterministic test.
    pub fn with_limits(mut self, timeout: Duration, output_limit: u64) -> Self {
        self.timeout = timeout;
        self.output_limit = output_limit;
        self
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
        let mut command = self.command();
        command.args(["-l", "-E", "sha256", "-f"]).arg(public);
        let (exit, stdout, _) = self.capture(command)?;
        if exit != Some(0) {
            return Err(Error::new(
                ErrorCode::Identity,
                "OpenSSH rejected the public identity",
            ));
        }
        let text = String::from_utf8_lossy(&stdout);
        let mut lines = text.lines();
        let fingerprint = lines.next().and_then(|line| line.split_whitespace().nth(1));
        match fingerprint {
            Some(value) if is_fingerprint(value) && lines.next().is_none() => Ok(value.to_owned()),
            _ => Err(Error::new(
                ErrorCode::Identity,
                "OpenSSH public fingerprint is ambiguous",
            )),
        }
    }
    /// Generate exactly one new key; the caller checkpoints before invoking it.
    #[implements("FR-005-AC-2", "NFR-001-AC-2")]
    pub fn generate(
        &self,
        mode: SignerMode,
        key: &Path,
        prompt: PromptMode,
    ) -> Result<Option<i32>> {
        if mode == SignerMode::MacosNative {
            return Err(Error::new(
                ErrorCode::Unqualified,
                "native identity creation is unavailable; import an exact existing identity",
            ));
        }
        if std::fs::symlink_metadata(key).is_ok()
            || std::fs::symlink_metadata(key.with_extension("pub")).is_ok()
        {
            return Err(Error::new(
                ErrorCode::Artifact,
                "key artifacts already exist; generation will not overwrite",
            ));
        }
        let mut command = self.command();
        command.args([
            "-q",
            "-t",
            if mode == SignerMode::Software {
                "ed25519"
            } else {
                "ed25519-sk"
            },
            "-C",
            "signet",
        ]);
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
        self.run_signing(command, mode, prompt)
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
    fn run_signing(
        &self,
        mut command: Command,
        mode: SignerMode,
        prompt: PromptMode,
    ) -> Result<Option<i32>> {
        match prompt {
            PromptMode::LocalTerminal => {
                if !std::io::stdin().is_terminal()
                    || !std::io::stdout().is_terminal()
                    || !std::io::stderr().is_terminal()
                {
                    return Err(Error::new(
                        ErrorCode::Terminal,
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
                "OpenSSH signing command could not start",
            )
        })?);
        let status = if prompt == PromptMode::BatchFixture {
            let started = Instant::now();
            loop {
                if started.elapsed() >= self.timeout {
                    return Err(Error::new(ErrorCode::Timeout, "OpenSSH batch operation exceeded its deadline"));
                }
                if let Some(status) = child.0.try_wait()? {
                    break status;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        } else {
            child.0.wait()?
        };
        Ok(status.code())
    }
    /// Raw reusable EA migration seam; no SSH key/signature/certificate parser.
    #[implements("FR-003-AC-1", "FR-003-AC-2", "FR-003-AC-4", "FR-003-AC-6")]
    pub fn verify_raw(
        &self,
        payload: &[u8],
        signature: &[u8],
        namespace: &str,
        principal: &str,
        expected_fingerprint: &str,
        allowed_signers: &[u8],
    ) -> Result<Verification> {
        validate_atom(namespace)?;
        validate_atom(principal)?;
        if payload.len() > crate::statement::MAX_INPUT
            || signature.len() > 65536
            || allowed_signers.len() > crate::statement::MAX_INPUT
        {
            return Err(Error::new(
                ErrorCode::Oversized,
                "verification input exceeds protocol bounds",
            ));
        }
        if !is_fingerprint(expected_fingerprint) {
            return Err(Error::new(
                ErrorCode::Invalid,
                "invalid expected fingerprint",
            ));
        }
        let directory = tempfile::tempdir()?;
        let message = directory.path().join("payload");
        let sig = directory.path().join("signature");
        let policy = directory.path().join("allowed-signers");
        crate::session::write_new(&message, payload)?;
        crate::session::write_new(&sig, signature)?;
        crate::session::write_new(&policy, allowed_signers)?;
        let mut check = self.command();
        check
            .args(["-Y", "check-novalidate", "-vv", "-n", namespace, "-s"])
            .arg(&sig)
            .stdin(File::open(&message)?);
        let (check_exit, _, check_stderr) = self.capture(check)?;
        let mut verify = self.command();
        verify
            .args(["-Y", "verify", "-vv", "-f"])
            .arg(policy)
            .args(["-I", principal, "-n", namespace, "-s"])
            .arg(sig)
            .stdin(File::open(message)?);
        let (verify_exit, stdout, stderr) = self.capture(verify)?;
        let fingerprint = if verify_exit == Some(0) {
            successful_fingerprint(&stdout, principal, namespace)
        } else {
            None
        };
        let signature_valid = check_exit == Some(0);
        Ok(Verification {
            signature_valid,
            principal_trusted: signature_valid
                && verify_exit == Some(0)
                && fingerprint.as_deref() == Some(expected_fingerprint),
            fingerprint,
            flags: if signature_valid {
                Flags::from_verify_stderr(&check_stderr)
            } else {
                Flags::default()
            },
            check_exit,
            verify_exit,
            verify_stdout: String::from_utf8_lossy(&stdout).into_owned(),
            verify_stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }
    #[implements("FR-003-AC-5")]
    fn capture(&self, mut command: Command) -> Result<(Option<i32>, Vec<u8>, Vec<u8>)> {
        let mut stdout = tempfile::tempfile()?;
        let mut stderr = tempfile::tempfile()?;
        command
            .stdout(stdout.try_clone()?)
            .stderr(stderr.try_clone()?);
        let mut child = ReapedChild(command
            .spawn()
            .map_err(|_| Error::new(ErrorCode::Unavailable, "OpenSSH command could not start"))?);
        let started = Instant::now();
        let status = loop {
            let oversized = stdout.metadata()?.len() > self.output_limit
                || stderr.metadata()?.len() > self.output_limit;
            if oversized || started.elapsed() >= self.timeout {
                return Err(Error::new(
                    if oversized {
                        ErrorCode::Oversized
                    } else {
                        ErrorCode::Timeout
                    },
                    "OpenSSH verification exceeded its bound",
                ));
            }
            if let Some(status) = child.0.try_wait()? {
                break status;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        if stdout.metadata()?.len() > self.output_limit
            || stderr.metadata()?.len() > self.output_limit
        {
            return Err(Error::new(
                ErrorCode::Oversized,
                "OpenSSH output exceeds its bound",
            ));
        }
        stdout.rewind()?;
        stderr.rewind()?;
        let mut out = Vec::new();
        let mut err = Vec::new();
        stdout.read_to_end(&mut out)?;
        stderr.read_to_end(&mut err)?;
        Ok((status.code(), out, err))
    }
}
/// Every error path terminates and reaps a live child before returning.
struct ReapedChild(Child);
impl Drop for ReapedChild {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}
/// Filename OpenSSH uses for a signature, without guessing a replacement suffix.
pub fn signature_path(payload: &Path) -> PathBuf {
    let mut value = payload.as_os_str().to_owned();
    value.push(".sig");
    PathBuf::from(value)
}
/// Unique successful stdout fingerprint, generalized from EA's git-only observer.
#[implements("FR-003-AC-2")]
pub fn successful_fingerprint(stdout: &[u8], principal: &str, namespace: &str) -> Option<String> {
    let text = std::str::from_utf8(stdout).ok()?;
    let mut records = text.lines().filter(|line| line.starts_with("Good "));
    let record = records.next()?;
    if records.next().is_some() {
        return None;
    }
    let prefix = format!("Good \"{namespace}\" signature for {principal} with ");
    let (algorithm, fingerprint) = record.strip_prefix(&prefix)?.split_once(" key ")?;
    if !matches!(
        algorithm,
        "RSA"
            | "DSA"
            | "ECDSA"
            | "ED25519"
            | "ED25519-SK"
            | "ECDSA-SK"
            | "RSA-CERT"
            | "DSA-CERT"
            | "ECDSA-CERT"
            | "ED25519-CERT"
            | "ED25519-SK-CERT"
            | "ECDSA-SK-CERT"
    ) || !is_fingerprint(fingerprint)
    {
        return None;
    }
    Some(fingerprint.to_owned())
}
