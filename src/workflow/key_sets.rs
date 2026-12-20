// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Explicit TUI selections. Only the application generates directory names.
//! Each set owns its sessions. Receiver replay state stays in the original home.
use std::path::{Path, PathBuf};

use ix_trace_rs::implements;
use uuid::Uuid;

use crate::identity::LocalPolicy;
use crate::session::check_private;
use crate::{Error, ErrorLayer, Result};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct KeySet(Option<Uuid>);

impl KeySet {
    #[implements("FR-007-AC-17")]
    pub(crate) fn fresh() -> Self {
        Self(Some(Uuid::new_v4()))
    }

    #[implements("FR-007-AC-17")]
    pub(crate) fn root(self, home: &Path) -> PathBuf {
        match self.0 {
            None => home.to_owned(),
            Some(id) => home.join("key-sets").join(id.to_string()),
        }
    }

    #[implements("FR-007-AC-17")]
    pub(crate) fn policy(self, home: &Path, initial: &Path) -> LocalPolicy {
        match self.0 {
            None => LocalPolicy::new(initial),
            Some(_) => LocalPolicy::new(&self.root(home).join("policy")),
        }
    }

    pub(crate) fn label(self) -> String {
        self.0.map_or_else(
            || "Default".into(),
            |id| format!("{:08x}", id.as_fields().0),
        )
    }

    #[implements("FR-007-AC-17", "NFR-001-AC-1")]
    pub(crate) fn list(home: &Path) -> Result<Vec<Self>> {
        let mut sets = vec![Self::default()];
        let directory = home.join("key-sets");
        let io = Error::io_at(ErrorLayer::Policy);
        if !directory.try_exists().map_err(&io)? {
            return Ok(sets);
        }
        check_private(&directory, true, ErrorLayer::Policy)?;
        for entry in std::fs::read_dir(&directory).map_err(&io)? {
            let entry = entry.map_err(&io)?;
            let name = entry.file_name();
            let Some(id) = name.to_str().and_then(|s| Uuid::parse_str(s).ok()) else {
                continue;
            };
            if name != id.to_string().as_str() || !entry.file_type().map_err(&io)?.is_dir() {
                continue;
            }
            check_private(&entry.path(), true, ErrorLayer::Policy)?;
            sets.push(Self(Some(id)));
        }
        sets[1..].sort_by_key(|set| set.0);
        Ok(sets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::private_dir;
    use ix_trace_rs::trace;

    #[test]
    #[trace("FR-007-AC-17", "NFR-001-AC-1")]
    fn listing_is_read_only_and_keeps_explicit_policy_and_recovery_roots_distinct() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let initial = home.join("custom");
        let default = KeySet::default();
        assert_eq!(KeySet::list(home).unwrap(), [default]);
        assert_eq!(default.policy(home, &initial).directory(), initial);
        let extra = KeySet::fresh();
        assert!(!extra.root(home).exists());
        private_dir(&extra.root(home).join("sessions"), ErrorLayer::Session).unwrap();
        assert!(!extra.policy(home, &initial).directory().exists());
        assert_eq!(KeySet::list(home).unwrap(), [default, extra]);
        assert_ne!(extra.root(home), default.root(home));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(extra.root(home), KeySet::fresh().root(home)).unwrap();
            assert_eq!(KeySet::list(home).unwrap(), [default, extra]);
        }
    }
}
