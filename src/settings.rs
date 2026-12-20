// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Local settings shared by Signet and foreground signing hosts (feature `cli`).
//! Supply overrides only from trusted host configuration, never from a tag or repository.
//! Resolution reads configuration without probing OpenSSH or creating state.
//!
//! ```no_run
//! use ix_signet::{settings, tui};
//! use std::path::Path;
//!
//! fn sign(verifier_dir: &Path, validated_tag: &str)
//!     -> ix_signet::Result<Option<tui::SignedGitApproval>>
//! {
//!     let paths = settings::resolve(Default::default())?;
//!     tui::sign_git_approval(&paths.home, verifier_dir, &paths.keygen, validated_tag)
//! }
//! ```
use std::path::{Path, PathBuf};

use ix_cli_kit::config;
use ix_trace_rs::implements;
use serde::Deserialize;

use crate::{acceptance::PolicySources, statement, Error, ErrorCode, ErrorLayer, Result};

/// Explicit inputs equivalent to the corresponding Signet flags.
#[derive(Clone, Copy, Debug, Default)]
pub struct Overrides<'a> {
    /// Private state directory (`--home`).
    pub home: Option<&'a Path>,
    /// OpenSSH executable (`--keygen`).
    pub keygen: Option<&'a Path>,
    /// A named JSON file replacing auto-discovery (`--config`).
    pub config: Option<&'a Path>,
}

/// Effective local paths. These do not select a receiver enrollment.
#[derive(Debug)]
pub struct Resolved {
    /// Signet state root.
    pub home: PathBuf,
    /// Selected ssh-keygen executable, checked when the operation opens it.
    pub keygen: PathBuf,
    verifier_policy: Option<PathBuf>,
}

impl Resolved {
    /// Algorithm policy sources for standalone verification only.
    /// The guided Git host must separately select an independent verifier directory.
    #[implements("FR-006-AC-11")]
    pub fn verifier_sources(&self, flag: Option<PathBuf>) -> PolicySources {
        PolicySources {
            flag,
            environment: std::env::var_os("SIGNET_VERIFIER_POLICY").map(PathBuf::from),
            config: self.verifier_policy.clone(),
        }
    }
}

/// Resolve explicit overrides, then SIGNET_HOME and SIGNET_KEYGEN, JSON settings,
/// and platform defaults. An invalid settings file refuses even with overrides.
#[implements("FR-006-AC-3", "FR-007-AC-12", "FR-018-AC-18")]
pub fn resolve(overrides: Overrides<'_>) -> Result<Resolved> {
    let file = file_config(overrides.config)?;
    let home = state_home(
        overrides.home.map(PathBuf::from),
        std::env::var_os("SIGNET_HOME").map(PathBuf::from),
        file.home,
        user_home(),
        cfg!(windows),
    )?;
    let keygen = config::resolve(
        overrides.keygen.map(PathBuf::from),
        std::env::var_os("SIGNET_KEYGEN").map(|v| ("SIGNET_KEYGEN", PathBuf::from(v))),
        file.keygen,
        PathBuf::from(if cfg!(windows) {
            "C:/Windows/System32/OpenSSH/ssh-keygen.exe"
        } else {
            "/usr/bin/ssh-keygen"
        }),
    )
    .value;

    Ok(Resolved {
        home,
        keygen,
        verifier_policy: file.verifier_policy,
    })
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    home: Option<PathBuf>,
    keygen: Option<PathBuf>,
    verifier_policy: Option<PathBuf>,
}

fn invalid(message: &'static str) -> Error {
    Error::new(ErrorCode::Invalid, ErrorLayer::Request, message)
}
fn oversized(message: &'static str) -> Error {
    Error::new(ErrorCode::Oversized, ErrorLayer::Request, message)
}

#[implements("FR-006-AC-3", "FR-018-AC-18")]
fn user_home() -> Option<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    config::xdg::honour_override(std::env::var_os(var).as_deref())
}

/// Only discover settings in an absolute user home, never the current directory.
#[implements("FR-006-AC-3", "FR-007-AC-12")]
fn file_config(named: Option<&Path>) -> Result<FileConfig> {
    let default;
    let path = if let Some(path) = named {
        path
    } else {
        let Some(home) = user_home() else {
            return Ok(FileConfig::default());
        };
        default = home.join(".ix/signet/config.json");
        if !default
            .try_exists()
            .map_err(|_| invalid("cannot inspect ~/.ix/signet/config.json"))?
        {
            return Ok(FileConfig::default());
        }
        &default
    };
    let missing = || invalid("named config is missing");
    let metadata = std::fs::metadata(path).map_err(|_| missing())?;
    if !metadata.is_file() {
        return Err(invalid("config must be a regular JSON file"));
    }
    if metadata.len() > u64::try_from(statement::MAX_INPUT).unwrap_or(u64::MAX) {
        return Err(oversized("config exceeds input bound"));
    }
    let file: FileConfig = match config::load_json(path)
        .map_err(|_| invalid("invalid JSON config (default ~/.ix/signet/config.json)"))?
    {
        config::Loaded::Present(value) => value,
        config::Loaded::Absent => return Err(missing()),
    };
    if named.is_none()
        && [&file.home, &file.keygen, &file.verifier_policy]
            .into_iter()
            .flatten()
            .any(|p| !p.is_absolute())
    {
        return Err(invalid("use absolute paths in ~/.ix/signet/config.json"));
    }
    Ok(file)
}

#[implements("FR-006-AC-3", "FR-018-AC-18")]
fn state_home(
    flag: Option<PathBuf>,
    environment: Option<PathBuf>,
    file: Option<PathBuf>,
    profile: Option<PathBuf>,
    windows: bool,
) -> Result<PathBuf> {
    let default_home = profile
        .filter(|p| p.is_absolute())
        .map(|p| p.join(".signet"))
        .or_else(|| (!windows).then(|| PathBuf::from(".signet")));
    let home = config::resolve(
        flag,
        environment.map(|p| ("SIGNET_HOME", p)),
        file,
        default_home.unwrap_or_default(),
    )
    .value;
    if home.as_os_str().is_empty() {
        return Err(invalid("Set --home or SIGNET_HOME for local state"));
    }
    Ok(home)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ix_trace_rs::trace;
    #[test]
    #[trace("FR-006-AC-3", "FR-018-AC-18")]
    fn windows_state_requires_a_profile_or_explicit_home() {
        for profile in [None, Some(PathBuf::new()), Some("relative".into())] {
            assert_eq!(
                state_home(None, None, None, profile, true)
                    .unwrap_err()
                    .code,
                ErrorCode::Invalid
            );
        }
        let profile = std::env::current_dir().unwrap();
        assert_eq!(
            state_home(None, None, None, Some(profile.clone()), true).unwrap(),
            profile.join(".signet")
        );
        for (flag, env, file, expected) in [
            (Some("flag"), Some("env"), Some("file"), "flag"),
            (None, Some("env"), Some("file"), "env"),
            (None, None, Some("file"), "file"),
        ] {
            let home = state_home(
                flag.map(PathBuf::from),
                env.map(PathBuf::from),
                file.map(PathBuf::from),
                None,
                true,
            )
            .unwrap();
            assert_eq!(home, Path::new(expected));
        }
        assert!(state_home(None, Some(PathBuf::new()), None, None, true).is_err());
        assert_eq!(
            state_home(None, None, None, None, false).unwrap(),
            Path::new(".signet")
        );
    }
}
