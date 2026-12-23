// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Consumed nonces: one verifier-owned store, written atomically with the
//! receiver clock's high-water.
use std::path::{Path, PathBuf};
use std::time::Duration;

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};

use crate::acceptance::{window_open, Approved, ReceiverClock};
use crate::session::{atomic_write, lock_file_within, private_dir, read_private};
use crate::statement::{canonical, canonical_records, decode, digest, is_digest, MAX_TIME};
use crate::{Error, ErrorCode, ErrorLayer, Machine, Result, UndeclaredTransition};

/// Most live entries a store holds.
const MAX_ENTRIES: usize = 8192;
const STORE_VERSION: u32 = 1;
/// Longest wait for another commit before refusing as locked.
const COMMIT_WAIT: Duration = Duration::from_secs(5);

/// What makes a nonce unique: namespace, audience, principal and nonce.
#[derive(Serialize)]
struct NonceKey<'a>(&'a str, &'a str, &'a str, Option<&'a str>);
canonical_records!(NonceKey<'_>);

/// States of one nonce key in a store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NonceState {
    /// No entry.
    Unseen,
    /// Entry held until its expiry.
    Consumed,
    /// Entry removed after expiry.
    Pruned,
}
/// Operations of the nonce machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NonceStep {
    /// `consume`.
    Consume,
    /// `prune`.
    Prune,
}
/// The one transition function of the nonce machine.
#[implements("FR-002-AC-2", "FR-002-AC-4")]
pub fn next(
    state: NonceState,
    step: NonceStep,
) -> std::result::Result<NonceState, UndeclaredTransition> {
    match (state, step) {
        (NonceState::Unseen, NonceStep::Consume) => Ok(NonceState::Consumed),
        (NonceState::Consumed, NonceStep::Prune) => Ok(NonceState::Pruned),
        (NonceState::Unseen, NonceStep::Prune)
        | (NonceState::Consumed, NonceStep::Consume)
        | (NonceState::Pruned, NonceStep::Consume | NonceStep::Prune) => {
            Err(UndeclaredTransition {
                machine: Machine::Nonce,
                state: match state {
                    NonceState::Unseen => "unseen",
                    NonceState::Consumed => "consumed",
                    NonceState::Pruned => "pruned",
                },
                event: match step {
                    NonceStep::Consume => "consume",
                    NonceStep::Prune => "prune",
                },
            })
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReplayEntry {
    key: String,
    expires_at: u64,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReplayRecord {
    version: u32,
    high_water: u64,
    entries: Vec<ReplayEntry>,
}
/// Proof that an approved statement passed the consume guard.
#[derive(Debug)]
pub(crate) struct ConsumeReceipt(());

/// Any failure to read, understand or write the store.
fn broken(_: Error) -> Error {
    Error::new(
        ErrorCode::Storage,
        ErrorLayer::Replay,
        "replay store is unreadable, malformed or unwritable; repair it by hand",
    )
}

/// Durable local replay store; verifier-owned path, never chosen by a request.
pub struct ReplayStore {
    directory: PathBuf,
}
impl ReplayStore {
    /// Select private storage for one verifier's accepted nonces.
    pub fn new(directory: &Path) -> Result<Self> {
        private_dir(directory, ErrorLayer::Replay)?;
        Ok(Self {
            directory: directory.to_owned(),
        })
    }
    fn read(&self, path: &Path) -> Result<ReplayRecord> {
        if std::fs::symlink_metadata(path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return Ok(ReplayRecord {
                version: STORE_VERSION,
                high_water: 0,
                entries: Vec::new(),
            });
        }
        let record: ReplayRecord = read_private(path, ErrorLayer::Replay)
            .and_then(|bytes| decode(&bytes, ErrorLayer::Replay))
            .map_err(broken)?;
        if record.version != STORE_VERSION
            || record.entries.len() > MAX_ENTRIES
            || record.high_water > MAX_TIME
            || record
                .entries
                .iter()
                .any(|e| !is_digest(&e.key) || e.expires_at == 0 || e.expires_at > MAX_TIME)
        {
            return Err(broken(Error::new(
                ErrorCode::Invalid,
                ErrorLayer::Replay,
                "replay store version or bound invalid",
            )));
        }
        Ok(record)
    }
    /// Commit an approved statement. The window is checked again with the clock
    /// read inside the same lock that writes a single-use nonce.
    #[implements("FR-002-AC-2", "FR-002-AC-4", "FR-002-AC-5")]
    pub(crate) fn consume(
        &self,
        approved: &Approved<'_>,
        clock: &dyn ReceiverClock,
    ) -> Result<ConsumeReceipt> {
        let statement = approved.statement();
        let fields = statement.fields();
        // A concurrent commit is brief: waiting lets the loser of a race see the
        // consumed nonce and refuse it as a replay.
        let _lock = lock_file_within(
            &self.directory.join("lock"),
            ErrorLayer::Replay,
            COMMIT_WAIT,
        )?;
        let now = clock.now()?;
        if !window_open(statement, now) {
            return Err(Error::new(
                ErrorCode::Policy,
                ErrorLayer::Request,
                "acceptance window closed before the commit",
            ));
        }
        if !fields.purpose.single_use() {
            return Ok(ConsumeReceipt(()));
        }
        let path = self.directory.join("nonces.json");
        let mut record = self.read(&path)?;
        if now < record.high_water {
            return Err(Error::new(
                ErrorCode::Policy,
                ErrorLayer::Replay,
                "receiver clock precedes replay high-water",
            ));
        }
        let mut live = Vec::with_capacity(record.entries.len());
        for entry in record.entries {
            if entry.expires_at > now {
                live.push(entry);
            } else {
                next(NonceState::Consumed, NonceStep::Prune)?;
            }
        }
        record.entries = live;
        let key = digest(&canonical(&NonceKey(
            fields.purpose.namespace(),
            &fields.audience,
            &fields.principal,
            fields.nonce.as_deref(),
        ))?);
        if record.entries.iter().any(|entry| entry.key == key) {
            return Err(Error::new(
                ErrorCode::Replay,
                ErrorLayer::Replay,
                "nonce has already been accepted",
            ));
        }
        if record.entries.len() >= MAX_ENTRIES {
            return Err(Error::new(
                ErrorCode::Oversized,
                ErrorLayer::Replay,
                "replay store full; wait for expiry",
            ));
        }
        next(NonceState::Unseen, NonceStep::Consume)?;
        record.entries.push(ReplayEntry {
            key,
            expires_at: fields.expires_at.ok_or_else(|| {
                Error::new(
                    ErrorCode::Policy,
                    ErrorLayer::Request,
                    "single-use expiry missing",
                )
            })?,
        });
        record.high_water = now;
        let bytes = serde_json::to_vec(&record).map_err(Error::json_at(ErrorLayer::Replay))?;
        atomic_write(&path, &bytes, ErrorLayer::Replay).map_err(broken)?;
        Ok(ConsumeReceipt(()))
    }
}
