// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Private, locked, atomic session storage and the lifecycle it records.
#[cfg(all(feature = "cli", any(target_os = "linux", target_os = "macos")))]
pub(crate) mod integrated;
pub mod lifecycle;
mod record;
mod store;

pub use lifecycle::{
    enroll_next, next_action, offered, offered_home, sign_next, AttemptOutcome, EnrollEvent,
    EnrollStage, HomeOperation, Operation, OperationKind, SignEvent, SignStage, Stage,
};
pub use record::{
    AttemptRecord, EnrollStep, EnrollWork, NativeReference, OperatorAction, Provenance,
    PublicationIntent, SessionRecord, SignStep, SignWork, StepKey, VerifiedStep, Work,
    SESSION_VERSION,
};
#[cfg(test)]
pub(crate) use store::fault;
pub use store::{
    archive, atomic_write, check_private, lock_file, private_dir, read_bounded, read_private,
    write_new, ArchivedSession, Checkpoint, FileLock, Session, SessionView,
};
pub(crate) use store::{
    claim_request, claimed, lock_file_shared, lock_file_within, read_artifact, remove_private,
    require_private_storage, session_ids, Claimed, STAGED_PREFIX,
};
