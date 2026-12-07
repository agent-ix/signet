// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Publishing a complete enrollment into a digest-bound signer policy.
use ix_trace_rs::implements;

use super::{enroll::require_fresh, same_tool};
use crate::enrollment::Enrollment;
use crate::identity::{check_identity, LocalPolicy};
use crate::openssh::OpenSsh;
use crate::session::{
    lifecycle, lock_file, private_dir, Operation, PublicationIntent, Session, SessionRecord,
};
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Commit every recorded identity to a new digest-bound local policy, or finish
/// an interrupted publication at the same destination. The policy lock is held
/// from the fresh check to the last file.
#[implements(
    "FR-004-AC-8",
    "FR-004-AC-10",
    "FR-004-AC-19",
    "FR-005-AC-3",
    "FR-005-AC-5",
    "FR-013-AC-2",
    "FR-015-AC-6"
)]
pub fn publish_enrollment(
    session: &mut Session,
    tool: &OpenSsh,
    policy: &LocalPolicy,
) -> Result<Enrollment> {
    let work = session.record().enrolling()?;
    lifecycle::require(session.stage(), Operation::Publish)?;
    if !same_tool(&session.record().provenance, tool) {
        return Err(Error::new(
            ErrorCode::Unavailable,
            ErrorLayer::Tool,
            "selected tool differs from session provenance",
        ));
    }
    let enrollment = work.enrollment()?.ok_or_else(|| {
        Error::new(
            ErrorCode::Interrupted,
            ErrorLayer::Session,
            "not every planned key is recorded",
        )
    })?;
    let intended = work.publication.clone();
    session.check_artifacts()?;
    check_identity(&enrollment, tool)?;
    private_dir(policy.directory(), ErrorLayer::Policy)?;
    let _lock = lock_file(&policy.directory().join("lock"), ErrorLayer::Policy)?;
    let directory =
        std::fs::canonicalize(policy.directory()).map_err(Error::io_at(ErrorLayer::Policy))?;
    match intended {
        Some(intent) if intent.directory != directory => {
            return Err(Error::new(
                ErrorCode::Identity,
                ErrorLayer::Policy,
                "publication target cannot change",
            ));
        }
        Some(_) => {}
        None => {
            require_fresh(policy)?;
            let intent = PublicationIntent {
                directory,
                allowed_signers_digest: enrollment.allowed_signers_digest().to_owned(),
            };
            session.commit(|record| record.begin_publish(intent))?;
        }
    }
    policy.intended_files(&enrollment, true)?;
    session.commit(|record: &mut SessionRecord| record.published(true))?;
    Ok(enrollment)
}
