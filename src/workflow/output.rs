// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The one rule for every file Signet hands to somebody else: checked before
//! any effect, written whole, never over another file.
use std::path::{Path, PathBuf};

use ix_trace_rs::implements;
use serde::Serialize;

use crate::session::write_new;
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// An output path found creatable before the operation that fills it began.
/// Nothing exists at the path until [`FreshOutput::write`] succeeds.
#[derive(Debug)]
pub struct FreshOutput {
    path: PathBuf,
}
impl FreshOutput {
    /// Check that `path` is absent, symbolic links not followed, and that a
    /// temporary file can be made in its parent. It leaves nothing behind.
    #[implements("FR-006-AC-9")]
    pub fn reserve(path: &Path) -> Result<Self> {
        let refused = || {
            Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Output,
                "the output path cannot be created fresh",
            )
        };
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) | Err(_) => return Err(refused()),
        }
        if path.file_name().is_none() {
            return Err(refused());
        }
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        drop(tempfile::NamedTempFile::new_in(parent).map_err(|_| refused())?);
        Ok(Self {
            path: path.to_owned(),
        })
    }
    /// The reserved path.
    pub fn path(&self) -> &Path {
        &self.path
    }
    /// Write `value` as indented JSON, whole or not at all.
    #[implements("FR-006-AC-9")]
    pub fn write(&self, value: &impl Serialize) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(value).map_err(Error::json_at(ErrorLayer::Output))?;
        write_new(&self.path, &bytes, ErrorLayer::Output)
    }
}
