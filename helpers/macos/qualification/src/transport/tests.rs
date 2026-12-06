// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
use super::*;
use ix_signet::{identity::{Enrollment, IdentitySnapshot}, openssh::AuthenticatorClass, session::{self, Stage}, statement::{digest, Profile, Purpose, Statement}};
use ix_trace_rs::trace;

struct Policy { enrollment: Enrollment, allowed: Vec<u8> }
impl IdentityPolicy for Policy {
    fn snapshot(&self) -> Result<IdentitySnapshot> { Ok(IdentitySnapshot { enrollment: self.enrollment.clone(), allowed_signers: self.allowed.clone() }) }
}
struct Fixture { directory: tempfile::TempDir, tool: OpenSsh, policy: Policy, session: Session, key: SoftwareKey }
impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let key = SoftwareKey::generate().unwrap();
        let public = directory.path().join("policy.pub");
        session::write_new(&public, key.public_key().unwrap().as_bytes()).unwrap();
        let handle = directory.path().join("reference-only");
        session::write_new(&handle, b"software key lives only in memory").unwrap();
        let tool = OpenSsh::new(Path::new("/usr/bin/ssh-keygen")).unwrap();
        let fingerprint = tool.fingerprint(&public).unwrap();
        let allowed = format!("operator {}\n", key.public_key().unwrap()).into_bytes();
        let policy = Policy { enrollment: Enrollment { version: 1, fingerprint: fingerprint.clone(), principal: "operator".into(), handle, public_key: public, native_identity: None, mode: SignerMode::Software, declared_class: AuthenticatorClass::Software, allowed_signers_digest: digest(&allowed) }, allowed };
        let statement = Statement { version: 1, purpose: Purpose::CliApproval { command: "cargo check".into(), working_directory: "/src".into() }, audience: "local".into(), subject_digest: digest(b"subject"), principal: "operator".into(), signer_fingerprint: fingerprint, request_id: uuid::Uuid::new_v4().to_string(), nonce: Some(uuid::Uuid::new_v4().to_string()), issued_at: 100, expires_at: Some(200) };
        let session = workflow::begin_request(&directory.path().join("sessions"), &tool, &policy, statement, Profile::FullV1).unwrap();
        Self { directory, tool, policy, session, key }
    }
}

#[test]
#[trace("FR-011-AC-1", "FR-011-AC-3", "FR-011-AC-5", "FR-011-AC-6")]
fn stock_openssh_uses_one_agent_grant_and_software_callback() {
    let mut fixture = Fixture::new();
    let before = std::fs::read(fixture.session.payload_path()).unwrap();
    assert!(!fixture.directory.path().join("policy").exists());
    let report = qualify(&mut fixture.session, &fixture.tool, &fixture.policy, fixture.key, CancellationToken::new(), Limits::default()).unwrap();
    assert_eq!((report.tickets, report.callbacks), (1, 1));
    assert_eq!(fixture.session.record().stage, Stage::Verified);
    assert_eq!(std::fs::read(fixture.session.payload_path()).unwrap(), before);
    let verification = &fixture.session.record().verification.as_ref().unwrap();
    assert!(verification.signature_valid && verification.principal_trusted);
    let evidence = workflow::export(&mut fixture.session, &fixture.tool, &fixture.policy).unwrap();
    assert_eq!(evidence.verification.declared_class, Some(AuthenticatorClass::Software));
    assert_eq!(evidence.verification.user_present, None);
    assert_eq!(evidence.verification.user_verified, None);
    assert!(!evidence.verification.helper_enrollment_trusted && !evidence.verification.trusted_display);
}

#[test]
#[trace("FR-011-AC-3", "FR-011-AC-4")]
fn exact_typed_admission_refuses_mutations_and_hostile_inner_lengths() {
    let fixture = Fixture::new();
    let selection = workflow::prepare_sign(&fixture.session, &fixture.tool, &fixture.policy).unwrap();
    let approved = Approved::new(&selection, &fixture.key).unwrap();
    assert!(matches!(approved.decode(&approved.identity).unwrap(), Request::RequestIdentities));
    assert!(matches!(approved.decode(&approved.sign).unwrap(), Request::SignRequest(_)));
    for index in 0..approved.sign.len() {
        let mut changed = approved.sign.clone();
        changed[index] ^= 0xff;
        assert!(approved.decode(&changed).is_err(), "mutation {index}");
    }
    let mut trailing = approved.sign.clone(); trailing.push(0);
    assert!(approved.decode(&trailing).is_err());
    for body in [vec![13, 0, 15, 255, 255], vec![17, 0, 15, 255, 255], vec![27, 0, 15, 255, 255], vec![11, 0]] {
        assert!(approved.decode(&body).is_err());
    }
    let wrong = SoftwareKey::generate().unwrap();
    let wrong_key = encode(&Request::SignRequest(SignRequest { credential: PublicCredential::Key(wrong.0.public_key().key_data().clone()), data: approved.data.clone(), flags: 0 })).unwrap();
    assert!(approved.decode(&wrong_key).is_err());
    assert_eq!(fixture.session.record().stage, Stage::NotStarted);
}

#[test]
#[trace("FR-011-AC-5", "FR-011-AC-6")]
fn cancelled_before_work_has_no_signature_or_local_key_fallback() {
    let mut fixture = Fixture::new();
    let cancel = CancellationToken::new(); cancel.cancel();
    assert_eq!(qualify(&mut fixture.session, &fixture.tool, &fixture.policy, fixture.key, cancel, Limits::default()).unwrap_err().code, ErrorCode::Cancelled);
    assert_eq!(fixture.session.record().stage, Stage::NotStarted);
    assert!(!fixture.session.signature_path().exists());
}
