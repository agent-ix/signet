// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
#![allow(dead_code)]
use ix_signet::{
    identity::{Enrollment, LocalPolicy},
    keys::SignerMode,
    openssh::{OpenSsh, PromptMode},
    session::{OperatorAction, Session},
    statement::{digest, Profile, Purpose, Statement},
    workflow,
};
use std::path::{Path, PathBuf};

pub struct Fixture {
    pub directory: tempfile::TempDir,
    pub tool: OpenSsh,
    pub policy: LocalPolicy,
    pub enrollment: Enrollment,
    pub root: PathBuf,
}
impl Fixture {
    pub fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("sessions");
        let tool = OpenSsh::new(Path::new("/usr/bin/ssh-keygen")).unwrap();
        let policy = LocalPolicy::new(&directory.path().join("policy"));
        let mut session =
            workflow::begin_enrollment(&root, &tool, SignerMode::Software, "operator").unwrap();
        workflow::run_enrollment(&mut session, &tool, PromptMode::BatchFixture, None).unwrap();
        let enrollment = workflow::publish_enrollment(&mut session, &tool, &policy).unwrap();
        Self {
            directory,
            tool,
            policy,
            enrollment,
            root,
        }
    }
    pub fn statement(&self) -> Statement {
        Statement {
            version: 1,
            purpose: Purpose::CliApproval {
                command: "cargo check".into(),
                working_directory: "/src".into(),
            },
            audience: "local".into(),
            subject_digest: digest(b"subject"),
            principal: "operator".into(),
            signer_fingerprint: self.enrollment.fingerprint.clone(),
            request_id: uuid::Uuid::new_v4().to_string(),
            nonce: Some(uuid::Uuid::new_v4().to_string()),
            issued_at: 100,
            expires_at: Some(200),
        }
    }
    pub fn request(&self) -> Session {
        workflow::begin_request(
            &self.root,
            &self.tool,
            &self.policy,
            self.statement(),
            Profile::FullV1,
        )
        .unwrap()
    }
    pub fn signed(&self) -> Session {
        let mut session = self.request();
        workflow::sign(
            &mut session,
            &self.tool,
            &self.policy,
            PromptMode::BatchFixture,
            OperatorAction::Unknown,
        )
        .unwrap();
        session
    }
}
