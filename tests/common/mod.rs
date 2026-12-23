// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
//! A software signer policy built without a prompt, and signing through the
//! work-ticket route. Fixture keys are unencrypted and never leave the test.
#![allow(dead_code)]
use ix_signet::{
    capability::SignerCapability,
    enrollment::{EnrolledKey, Enrollment, PublicKey},
    identity::LocalPolicy,
    keys::{KeyRole, KeyType, SignerMode},
    openssh::{AuthenticatorClass, KeyUse, OpenSsh},
    session::{self, OperatorAction, Session},
    statement::{
        digest, ArtifactSubject, Profile, Purpose, Request, Response, SignatureEntry, Statement,
        StatementFields,
    },
    statement::{NAMESPACES, PROTOCOL_VERSION},
    workflow::{self, CompletionEvidence},
    ErrorLayer,
};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The canonical allowed-signers line of one public key record.
pub fn signer_line(principal: &str, public: &str) -> String {
    let mut fields = public.split_ascii_whitespace();
    format!(
        "{principal} namespaces=\"{}\" {} {}",
        NAMESPACES.join(","),
        fields.next().unwrap(),
        fields.next().unwrap()
    )
}

/// Generate one unencrypted software key and describe it as the primary key.
pub fn software_key_at(tool: &OpenSsh, principal: &str, handle: &Path) -> EnrolledKey {
    let generated = Command::new(tool.path())
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f"])
        .arg(handle)
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert!(generated.success());
    let public_key = handle.with_extension("pub");
    let public = std::fs::read_to_string(&public_key).unwrap();
    EnrolledKey {
        public: PublicKey {
            role: KeyRole::Primary,
            mode: SignerMode::Software,
            key_type: KeyType::Ed25519,
            declared_class: AuthenticatorClass::Software,
            fingerprint: tool.fingerprint(&public_key).unwrap(),
            allowed_signers_line: signer_line(principal, &public),
        },
        handle: handle.to_owned(),
        public_key,
        native_identity: None,
        passphrase_protected: false,
    }
}

/// Write the two files of a configured signer policy.
pub fn write_policy(directory: &Path, enrollment: &Enrollment) -> LocalPolicy {
    session::private_dir(directory, ErrorLayer::Policy).unwrap();
    session::write_new(
        &directory.join("allowed-signers"),
        &enrollment.allowed_signers(),
        ErrorLayer::Policy,
    )
    .unwrap();
    session::write_new(
        &directory.join("enrollment.json"),
        &serde_json::to_vec_pretty(enrollment).unwrap(),
        ErrorLayer::Policy,
    )
    .unwrap();
    LocalPolicy::new(directory)
}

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
        let base = std::fs::canonicalize(directory.path()).unwrap();
        let root = base.join("sessions");
        let tool = OpenSsh::new(Path::new("/usr/bin/ssh-keygen")).unwrap();
        let keys = base.join("keys");
        session::private_dir(&keys, ErrorLayer::Identity).unwrap();
        let key = software_key_at(&tool, "operator", &keys.join("key"));
        let enrollment = Enrollment::new("operator", vec![key]).unwrap();
        let policy = write_policy(&base.join("policy"), &enrollment);
        Self {
            directory,
            tool,
            policy,
            enrollment,
            root,
        }
    }
    pub fn fingerprint(&self) -> &str {
        &self.enrollment.primary().public.fingerprint
    }
    pub fn statement(&self) -> Statement {
        Statement::try_from(self.fields()).unwrap()
    }
    /// Fields with the fixed window 100 to 200 a receiver test reads at 150.
    pub fn fields(&self) -> StatementFields {
        StatementFields {
            version: PROTOCOL_VERSION,
            purpose: Purpose::CliApproval {
                command: "cargo check".into(),
                working_directory: "/src".into(),
            },
            audience: "local".into(),
            subject_digest: digest(b"subject"),
            principal: "operator".into(),
            signers: self.enrollment.signers(),
            request_id: uuid::Uuid::new_v4().to_string(),
            nonce: Some(uuid::Uuid::new_v4().to_string()),
            issued_at: 100,
            expires_at: Some(200),
        }
    }
    /// A release over the same window; it carries no nonce.
    pub fn release_fields(&self) -> StatementFields {
        StatementFields {
            purpose: Purpose::Release {
                tag: "refs/tags/v1.0.0".into(),
                manifest_digest: digest(b"manifest"),
                subjects: vec![ArtifactSubject {
                    name: "artifact.tar".into(),
                    digest: digest(b"artifact"),
                }],
            },
            nonce: None,
            ..self.fields()
        }
    }
    /// The signer's Response to a statement, whatever its window.
    pub fn response(&self, statement: Statement) -> Response {
        let request = Request::new(statement, Profile::FullV2).unwrap();
        let payload = self.directory.path().join(uuid::Uuid::new_v4().to_string());
        std::fs::write(&payload, request.signing_bytes().unwrap()).unwrap();
        let namespace = request.statement().fields().purpose.namespace();
        let handle = &self.enrollment.primary().handle;
        assert_eq!(
            sign(&self.tool, handle, &payload, namespace).unwrap(),
            Some(0)
        );
        let signature = ix_signet::openssh::signature_path(&payload);
        Response::new(
            request,
            vec![SignatureEntry {
                role: KeyRole::Primary,
                signature: std::fs::read_to_string(signature).unwrap(),
            }],
        )
        .unwrap()
    }
    /// A statement whose window is open now, which signing requires.
    pub fn live(&self) -> Statement {
        let now = now();
        Statement::try_from(StatementFields {
            issued_at: now,
            expires_at: Some(now + 600),
            ..self.fields()
        })
        .unwrap()
    }
    pub fn import(&self, statement: Statement) -> ix_signet::Result<Session> {
        workflow::import_request(
            &self.root,
            &self.tool,
            &self.policy,
            Request::new(statement, Profile::FullV2)?,
        )
    }
    pub fn request(&self) -> Session {
        self.import(self.live()).unwrap()
    }
    pub fn signed(&self) -> Session {
        let mut session = self.request();
        self.sign_session(&mut session).unwrap();
        session
    }
    /// One attempt through the work tickets, the test playing the child.
    pub fn sign_session(&self, session: &mut Session) -> ix_signet::Result<()> {
        let selection = workflow::prepare_sign(session, &self.tool, &self.policy)?;
        let payload = session.payload_path();
        let ticket = workflow::begin_sign_work(
            session,
            &self.tool,
            &self.policy,
            &selection,
            OperatorAction::Unknown,
        )?;
        let exit = sign(
            &self.tool,
            &self.enrollment.primary().handle,
            &payload,
            selection.namespace(),
        )?;
        ticket.complete(&self.tool, &self.policy, CompletionEvidence::observed(exit))
    }
}

/// The software Ed25519 signer capability of `tool`.
pub fn software_capability(tool: &OpenSsh) -> SignerCapability {
    tool.signer_capability(KeyType::Ed25519, SignerMode::Software)
        .unwrap()
}
/// The software key use `software_capability` admits.
pub fn software_key(handle: &Path) -> KeyUse<'_> {
    KeyUse {
        mode: SignerMode::Software,
        key_type: KeyType::Ed25519,
        handle,
    }
}
/// One unprompted software signature with an unencrypted fixture key.
pub fn sign(
    tool: &OpenSsh,
    handle: &Path,
    payload: &Path,
    namespace: &str,
) -> ix_signet::Result<Option<i32>> {
    let mut command = tool.signing_command(
        &software_capability(tool),
        software_key(handle),
        payload,
        namespace,
    )?;
    Ok(command
        .stdin(Stdio::null())
        .output()
        .expect("ssh-keygen starts")
        .status
        .code())
}
