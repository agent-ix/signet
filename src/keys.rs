// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Key types, tiers, roles, signer modes and the rules that combine them.
//!
//! Part of the pure observation baseline: no process, file or JSON access.
use std::fmt;

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};

use crate::authenticator::AuthenticatorClass;
use crate::openssh::Flags;

/// OpenSSH key types Signet knows, and the one definition of their names.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
#[serde(rename_all = "snake_case")]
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
    /// The only key type a companion key may have.
    pub const COMPANION: Self = Self::Mldsa44Ed25519;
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
    /// Names a public key record of this type begins with. Empty for a type no
    /// release implements.
    #[implements("FR-015-AC-6")]
    pub const fn public_names(self) -> &'static [&'static str] {
        match self {
            Self::Rsa => &["ssh-rsa"],
            Self::Dsa => &["ssh-dss"],
            Self::Ecdsa => &[
                "ecdsa-sha2-nistp256",
                "ecdsa-sha2-nistp384",
                "ecdsa-sha2-nistp521",
            ],
            Self::Ed25519 => &["ssh-ed25519"],
            Self::EcdsaSk => &["sk-ecdsa-sha2-nistp256@openssh.com"],
            Self::Ed25519Sk => &["sk-ssh-ed25519@openssh.com"],
            Self::Ecdsa384Sk => &["sk-ecdsa-sha2-nistp384@openssh.com"],
            Self::Mldsa44Ed25519 => &["ssh-mldsa44-ed25519"],
            Self::Mldsa87P384 => &[],
        }
    }
    /// Exact plain and certificate names accepted from a successful
    /// `ssh-keygen -Y` record. Empty for a type no release implements.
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
    /// The key type a verifier record's exact, case-sensitive name states; a
    /// `-CERT` name states the type of its signing key.
    #[implements("FR-003-AC-11")]
    pub fn from_verify_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|key_type| key_type.verify_names().contains(&name))
    }
    /// The fixed strength class of this type; nothing else changes it.
    #[implements("FR-016-AC-1")]
    pub const fn tier(self) -> Tier {
        match self {
            Self::Mldsa44Ed25519 | Self::Mldsa87P384 => Tier::PostQuantumDual,
            Self::Ecdsa384Sk => Tier::Classical384,
            Self::Ed25519 | Self::Ecdsa | Self::EcdsaSk | Self::Ed25519Sk => Tier::Classical256,
            Self::Rsa | Self::Dsa => Tier::Rejected,
        }
    }
    #[cfg(feature = "runtime")]
    pub(crate) const fn is_security_key(self) -> bool {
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

/// Strength class of a key type; a stronger tier compares greater.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum Tier {
    /// RSA and DSA: never enrolled, accepted or approved.
    #[serde(rename = "rejected")]
    Rejected,
    /// 256-bit curves.
    #[serde(rename = "classical_256")]
    Classical256,
    /// P-384 security keys.
    #[serde(rename = "classical_384")]
    Classical384,
    /// Composite ML-DSA and classical keys.
    #[serde(rename = "post_quantum_dual")]
    PostQuantumDual,
}
impl Tier {
    /// The name the tier has on the wire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rejected => "rejected",
            Self::Classical256 => "classical_256",
            Self::Classical384 => "classical_384",
            Self::PostQuantumDual => "post_quantum_dual",
        }
    }
}

/// The part one key plays in an enrollment and a signature set.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyRole {
    /// The key whose signer mode is the enrolled route.
    Primary,
    /// The software post-quantum key beside a hardware primary.
    Companion,
}

/// Route one key signs through; a declaration, not an attestation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
#[serde(rename_all = "snake_case")]
pub enum SignerMode {
    /// A private key file.
    Software,
    /// YubiKey FIDO user-presence mode.
    YubikeyTouch,
    /// FIDO user verification (PIN or biometric), not PIN-specific evidence.
    YubikeyUv,
    /// FIDO signing without required presence.
    YubikeyNoTouch,
    /// Existing macOS native SK handle with Apple's measured provider.
    MacosNative,
    /// Linux broker with a TPM key and fprintd authorization.
    LinuxFingerprint,
    /// Windows platform WebAuthn with required verification.
    WindowsHello,
}
impl SignerMode {
    /// True only for keys created by Signet's platform adapters.
    #[implements("FR-018-AC-14")]
    pub const fn platform_key(self) -> bool {
        matches!(self, Self::LinuxFingerprint | Self::WindowsHello)
    }
    /// The name the mode has on the wire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Software => "software",
            Self::YubikeyTouch => "yubikey_touch",
            Self::YubikeyUv => "yubikey_uv",
            Self::YubikeyNoTouch => "yubikey_no_touch",
            Self::MacosNative => "macos_native",
            Self::LinuxFingerprint => "linux_fingerprint",
            Self::WindowsHello => "windows_hello",
        }
    }
}

/// One row of the mode and declared class table. The first key type of a role
/// is the one used when the operator names none.
struct ModeRow {
    modes: &'static [SignerMode],
    class: AuthenticatorClass,
    primary: &'static [KeyType],
    companion: &'static [KeyType],
}
const YUBIKEY_MODES: &[SignerMode] = &[
    SignerMode::YubikeyTouch,
    SignerMode::YubikeyUv,
    SignerMode::YubikeyNoTouch,
];
const MODE_ROWS: &[ModeRow] = &[
    ModeRow {
        modes: &[SignerMode::LinuxFingerprint],
        class: AuthenticatorClass::LinuxTpm,
        primary: &[KeyType::Ecdsa],
        companion: &[],
    },
    ModeRow {
        modes: &[SignerMode::WindowsHello],
        class: AuthenticatorClass::WindowsPlatform,
        primary: &[KeyType::EcdsaSk],
        companion: &[],
    },
    ModeRow {
        modes: &[SignerMode::Software],
        class: AuthenticatorClass::Software,
        primary: &[KeyType::Ed25519, KeyType::Ecdsa, KeyType::Mldsa44Ed25519],
        companion: &[KeyType::COMPANION],
    },
    ModeRow {
        modes: YUBIKEY_MODES,
        class: AuthenticatorClass::YubikeyFido2,
        primary: &[KeyType::Ed25519Sk, KeyType::Ecdsa384Sk],
        companion: &[],
    },
    ModeRow {
        modes: YUBIKEY_MODES,
        class: AuthenticatorClass::WindowsHelloTpm,
        primary: &[KeyType::EcdsaSk],
        companion: &[],
    },
    ModeRow {
        modes: &[SignerMode::MacosNative],
        class: AuthenticatorClass::MacosSeBiometric,
        primary: &[KeyType::EcdsaSk],
        companion: &[],
    },
];

/// The class an operator who names none declares for a mode.
#[implements("FR-015-AC-2")]
pub const fn default_class(mode: SignerMode) -> AuthenticatorClass {
    match mode {
        SignerMode::Software => AuthenticatorClass::Software,
        SignerMode::YubikeyTouch | SignerMode::YubikeyUv | SignerMode::YubikeyNoTouch => {
            AuthenticatorClass::YubikeyFido2
        }
        SignerMode::MacosNative => AuthenticatorClass::MacosSeBiometric,
        SignerMode::LinuxFingerprint => AuthenticatorClass::LinuxTpm,
        SignerMode::WindowsHello => AuthenticatorClass::WindowsPlatform,
    }
}

/// One admitted combination of mode, declared class, role and key type, built
/// only by [`admit`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyChoice {
    mode: SignerMode,
    declared_class: AuthenticatorClass,
    role: KeyRole,
    key_type: KeyType,
}
impl KeyChoice {
    /// Signer mode of the key.
    pub const fn mode(self) -> SignerMode {
        self.mode
    }
    /// The operator's declaration about the key.
    pub const fn declared_class(self) -> AuthenticatorClass {
        self.declared_class
    }
    /// Role of the key.
    pub const fn role(self) -> KeyRole {
        self.role
    }
    /// Key type of the key.
    pub const fn key_type(self) -> KeyType {
        self.key_type
    }
}

/// Why one key is not admitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionDefect {
    /// The mode does not declare this class.
    ClassNotDeclared,
    /// The mode and class admit no key in this role.
    RoleNotAdmitted,
    /// The mode and class do not admit this key type in this role.
    KeyTypeNotAdmitted,
}
impl fmt::Display for AdmissionDefect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ClassNotDeclared => "the signer mode does not declare this authenticator class",
            Self::RoleNotAdmitted => "the signer mode and class admit no key in this role",
            Self::KeyTypeNotAdmitted => "the signer mode and class do not admit this key type",
        })
    }
}
impl std::error::Error for AdmissionDefect {}

/// Admit one key of an enrollment, choosing the row's default key type when the
/// operator names none. This table is the only link between a mode and a type.
#[implements("FR-015-AC-1")]
pub fn admit(
    mode: SignerMode,
    declared_class: AuthenticatorClass,
    role: KeyRole,
    key_type: Option<KeyType>,
) -> Result<KeyChoice, AdmissionDefect> {
    let row = MODE_ROWS
        .iter()
        .find(|row| row.class == declared_class && row.modes.contains(&mode))
        .ok_or(AdmissionDefect::ClassNotDeclared)?;
    let admitted = match role {
        KeyRole::Primary => row.primary,
        KeyRole::Companion => row.companion,
    };
    let default = *admitted.first().ok_or(AdmissionDefect::RoleNotAdmitted)?;
    let key_type = key_type.unwrap_or(default);
    if !admitted.contains(&key_type) {
        return Err(AdmissionDefect::KeyTypeNotAdmitted);
    }
    Ok(KeyChoice {
        mode,
        declared_class,
        role,
        key_type,
    })
}

/// The key types a primary of this mode and class may have, the default first.
/// Empty when the mode does not declare the class.
#[implements("FR-015-AC-1")]
pub fn primary_key_types(
    mode: SignerMode,
    declared_class: AuthenticatorClass,
) -> &'static [KeyType] {
    MODE_ROWS
        .iter()
        .find(|row| row.class == declared_class && row.modes.contains(&mode))
        .map_or(&[], |row| row.primary)
}

/// Whether a primary key may, must or must not have a companion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompanionRule {
    /// A dual or a single set.
    Optional,
    /// Never the sole key.
    Required,
    /// No companion beside it.
    Forbidden,
}
impl CompanionRule {
    /// The rule for a primary of this class, and of this mode where the record
    /// states one.
    #[implements("FR-015-AC-1", "FR-015-AC-2")]
    pub const fn for_primary(mode: Option<SignerMode>, declared_class: AuthenticatorClass) -> Self {
        match declared_class {
            AuthenticatorClass::MacosSeBiometric
            | AuthenticatorClass::WindowsHelloTpm
            | AuthenticatorClass::LinuxTpm
            | AuthenticatorClass::WindowsPlatform => Self::Required,
            AuthenticatorClass::Software | AuthenticatorClass::YubikeyFido2 => match mode {
                Some(
                    SignerMode::MacosNative
                    | SignerMode::WindowsHello
                    | SignerMode::LinuxFingerprint,
                ) => Self::Required,
                Some(SignerMode::Software) => Self::Forbidden,
                Some(
                    SignerMode::YubikeyTouch | SignerMode::YubikeyUv | SignerMode::YubikeyNoTouch,
                )
                | None => Self::Optional,
            },
        }
    }
}

/// One entry of a key list.
pub trait Keyed {
    /// Role of this entry.
    fn role(&self) -> KeyRole;
    /// What this entry asks for when it is the primary. A record that states
    /// neither mode nor class asks for nothing.
    fn companion_rule(&self) -> CompanionRule {
        CompanionRule::Optional
    }
}
impl Keyed for KeyChoice {
    fn role(&self) -> KeyRole {
        self.role
    }
    fn companion_rule(&self) -> CompanionRule {
        CompanionRule::for_primary(Some(self.mode), self.declared_class)
    }
}

/// Why a list of keys is not a key list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyListDefect {
    /// Two entries share a role.
    RepeatedRole,
    /// No entry is the primary.
    MissingPrimary,
    /// The companion follows the primary.
    CompanionAfterPrimary,
    /// The primary may not be the sole key.
    CompanionRequired,
    /// The primary takes no companion.
    CompanionNotAllowed,
}
impl fmt::Display for KeyListDefect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RepeatedRole => "two keys share one role",
            Self::MissingPrimary => "there is no primary key",
            Self::CompanionAfterPrimary => "the companion key is listed after the primary",
            Self::CompanionRequired => "this primary key is never the sole key",
            Self::CompanionNotAllowed => "this primary key takes no companion",
        })
    }
}
impl std::error::Error for KeyListDefect {}

/// Keys in signing order: at most one companion, then exactly one primary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyList<T> {
    companion: Option<T>,
    primary: T,
}
impl<T: Keyed> KeyList<T> {
    /// Check roles, order and the primary's companion rule.
    #[implements("FR-015-AC-1", "FR-015-AC-2")]
    pub fn new(keys: impl IntoIterator<Item = T>) -> Result<Self, KeyListDefect> {
        let mut companion = None;
        let mut primary = None;
        for key in keys {
            match key.role() {
                KeyRole::Companion => {
                    if companion.is_some() {
                        return Err(KeyListDefect::RepeatedRole);
                    }
                    if primary.is_some() {
                        return Err(KeyListDefect::CompanionAfterPrimary);
                    }
                    companion = Some(key);
                }
                KeyRole::Primary => {
                    if primary.replace(key).is_some() {
                        return Err(KeyListDefect::RepeatedRole);
                    }
                }
            }
        }
        let primary = primary.ok_or(KeyListDefect::MissingPrimary)?;
        match (primary.companion_rule(), companion.is_some()) {
            (CompanionRule::Required, false) => Err(KeyListDefect::CompanionRequired),
            (CompanionRule::Forbidden, true) => Err(KeyListDefect::CompanionNotAllowed),
            (CompanionRule::Required, true)
            | (CompanionRule::Forbidden, false)
            | (CompanionRule::Optional, _) => Ok(Self { companion, primary }),
        }
    }
    /// The primary key.
    pub const fn primary(&self) -> &T {
        &self.primary
    }
    /// The companion key, when there is one.
    pub const fn companion(&self) -> Option<&T> {
        self.companion.as_ref()
    }
    /// Keys in signing order, the primary last.
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.companion.iter().chain(std::iter::once(&self.primary))
    }
}

/// A key list serializes as the sequence of its keys in signing order.
impl<T: Keyed + Serialize> Serialize for KeyList<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

/// Presence flags a signature must show.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RequiredFlags {
    /// FIDO user presence.
    pub user_present: bool,
    /// FIDO user verification.
    pub user_verified: bool,
}
impl RequiredFlags {
    /// Whether observed flags meet every requirement; unknown flags meet none.
    #[implements("FR-003-AC-14")]
    pub fn satisfied_by(self, flags: Flags) -> bool {
        (!self.user_present || flags.user_present() == Some(true))
            && (!self.user_verified || flags.user_verified() == Some(true))
    }
}

/// The flags a key of this role and enrolled mode must show. A companion
/// requires none.
#[implements("FR-003-AC-14", "FR-018-AC-12")]
pub const fn required_flags(role: KeyRole, mode: SignerMode) -> RequiredFlags {
    let (user_present, user_verified) = match (role, mode) {
        (KeyRole::Companion, _)
        | (
            KeyRole::Primary,
            SignerMode::Software | SignerMode::YubikeyNoTouch | SignerMode::LinuxFingerprint,
        ) => (false, false),
        (KeyRole::Primary, SignerMode::YubikeyTouch | SignerMode::MacosNative) => (true, false),
        (KeyRole::Primary, SignerMode::YubikeyUv | SignerMode::WindowsHello) => (true, true),
    };
    RequiredFlags {
        user_present,
        user_verified,
    }
}

/// A value read from tool or verifier output. Only this crate's readers of that
/// output build one:
///
/// ```compile_fail
/// let claimed = ix_signet::keys::Observed::new(ix_signet::keys::KeyType::Ed25519Sk);
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observed<T>(T);
impl<T> Observed<T> {
    #[implements("FR-013-AC-1")]
    pub(crate) const fn new(value: T) -> Self {
        Self(value)
    }
    /// The observed value.
    pub const fn get(&self) -> &T {
        &self.0
    }
}

/// A value a person or record states, which nothing observed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Declared<T>(T);
impl<T> Declared<T> {
    /// Label a stated value.
    pub const fn new(value: T) -> Self {
        Self(value)
    }
    /// The stated value.
    pub const fn get(&self) -> &T {
        &self.0
    }
}
