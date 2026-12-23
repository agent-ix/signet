---
id: FR-018
title: Native Linux and Windows signing
type: FR
status: proposed
relationships:
  - {target: 'ix://agent-ix/signet/US-002', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-003', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-006', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-007', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-009', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-010', type: satisfies}
  - {target: 'ix://agent-ix/signet/signet_platform_attempt_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
  - {target: 'ix://agent-ix/signet/signet_signing_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_enrollment_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_key_capability_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_signermode', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_authenticatorclass', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_signatureobservation', type: references}
---
# FR-018: Native Linux and Windows signing

## Description

[ADR-007](../architecture/ADR-007-linux-windows-signing.md) separates platform
diagnostics, the legacy OpenSSH declaration and two explicit signing methods.
Linux uses a socket-activated broker with fprintd and an isolated TPM-wrapped
key. Windows uses platform WebAuthn with user verification required.
Both drivers use the same durable generation and signing operations and the
selected OpenSSH installation for verification and the ML-DSA companion.

Automated tests substitute credentials only in test builds. The attempt model
and cryptographic fixtures provide separate evidence from system-service,
native OS and hardware qualification. The broker's isolation depends on system
permissions. It does not implement the proposed TPM PolicySigned profile.

When the operator chooses a qualified platform method, Signet SHALL authorize
one primary signing attempt for the reviewed request and report only the
evidence the receiver can verify.

## Acceptance Criteria

| ID | Criteria | Verification |
|---|---|---|
| FR-018-AC-1 | Setup and refresh report the selected OpenSSH path and version, exact signing and companion support, and host-specific platform readiness. A FIDO provider alone never enables Hello. Unknown, blocked and available have distinct text and symbols. Refresh starts no authentication, reader claim, enrollment or session. | Test |
| FR-018-AC-2 | Setup shows method first and the required ML-DSA companion second on one screen, then the public signer name and its use. Review lists both roles, algorithms and evidence limits. A blocked method gives one corrective action and F2 details. Changing method clears stale fields. No key creation precedes confirmation. | Test |
| FR-018-AC-3 | CLI and TUI refuse an unqualified adapter, inaccessible private storage, missing companion capability or unsupported primary before enrollment starts. Missing FIDO support blocks only routes using that provider. Neither driver chooses a different signer, device or tool on failure. | Test |
| FR-018-AC-4 | On Windows, initial creation and every subsequent access enforce private ownership and restrictive access. Unsafe inheritance, foreign access, link substitution and unsupported storage refuse. Concurrent mutation, process death and failed durable replacement preserve the single-writer and recovery rules of FR-004. | Test |
| FR-018-AC-5 | Native Windows signing and generation require a local interactive console. Interrupt, timeout and child failure leave no owned descendants or pending prompts and restore terminal modes. No secret input is captured. Redirected or unsupported contexts refuse before invoking a signer. | Test |
| FR-018-AC-6 | Enrollment binds the selected platform credential to the OS principal, Signet identity, public key and fingerprint. Reconcile never creates another credential. Missing, changed or reset credentials block use and require explicit recovery or new enrollment with new trust confirmation. Public exports contain no private references. | Test |
| FR-018-AC-7 | Only the owning session may dispatch its exact primary once, after its companion has verified and the repeated admission checks and durable Begin have succeeded. A changed selection, missing prior artifact or failed save yields zero native calls. A retry preserves the completed companion and uses a new operation ID. | Test |
| FR-018-AC-8 | The Linux broker accepts only an authenticated local peer for the active account. It binds a fresh matching result from the claimed reader and service owner to one live operation. Foreign, stale, duplicated or out-of-order events grant nothing. Cancellation and disconnect revoke pending work and release the reader. | Test |
| FR-018-AC-9 | Linux signing requires broker authorization bound to the enrolled TPM key and exact signing input. Absent, expired, replayed or substituted authorization and direct invocation by the login user yield no signature. No software fallback or reusable authorization is issued. | Test |
| FR-018-AC-10 | Windows requires a platform credential and user verification. Wrong credential, origin, RP, challenge, signature input, key type or missing verified UP or UV refuses. A successful Hello dialog alone cannot complete signing. | Test |
| FR-018-AC-11 | A definitive refusal, biometric lockout, cancellation and an indeterminate result retain distinct causes. Uncertain work after Begin leaves unknown_interaction with no response. Resume only reconciles. Late results never complete a different attempt. A new attempt requires the explicit FR-004 retry guards. | Test |
| FR-018-AC-12 | Trust preview states each method's evidence limit. Verification and re-evaluation work without a local reader, TPM or biometric service. A Linux match never supplies UP or UV. Hello UV never identifies a gesture. A declaration never proves hardware or trusted display. A policy requiring absent evidence cannot approve. | Test |
| FR-018-AC-13 | Both drivers withhold the response until both signatures verify against the same canonical request and enrolled roles. The receiver detects tampering, missing companions and replay. Reports lead with outcome, reason and next action, with digests in details. Re-export and archive perform no signing. | Test |
| FR-018-AC-14 | Existing enrollments, responses and saved sessions preserve their previous meaning. Unknown modes and incompatible records refuse explicitly. An old Windows declaration cannot authorize the new local route. A verifier can trust a supported foreign route independently of local setup choices. | Test |
| FR-018-AC-15 | Windows Hello accepts the OS choice of PIN, fingerprint or face. No method picker, PIN field or camera requirement appears in Signet. The Windows OpenSSH declaration offered for new terminal setups requires UP and UV and its companion. It is explicitly labeled as a declaration. Existing trust records keep their enrolled flag requirements. | Test |
| FR-018-AC-16 | The Windows account check distinguishes available, absent, busy, unconfigured, disabled and unknown. Linux reports reader enumeration independently of TPM presence. No check requests consent, starts a scan, accesses templates, activates a stopped fingerprint service or grants native signing. A failed, malformed or timed-out probe stays inconclusive. | Test |
| FR-018-AC-17 | Every state, event and guard valuation of the platform attempt model either produces exactly its specified effect and destination or refuses without effect. A dispatch requires persisted Begin and a verified companion, cannot recur in one instance and can never follow closure. | Test |
| FR-018-AC-18 | Windows uses the absolute user profile for default settings and state. The selected Windows OpenSSH installation may place ssh-sk-helper.exe beside ssh-keygen.exe. A flat installation never borrows a helper from another installation or the search path. Helper admission still requires the expected usage and exit status. | Test |
| FR-018-AC-19 | On an unqualified storage host, setup distinguishes tool support from the local signing restriction. Enrollment reports the restriction before creating private directories or starting a generation step. Diagnostic checks remain available. No OpenSSH prompt asks for a Windows sign-in PIN. | Test |
| FR-018-AC-20 | On Windows, the holder of a session's exclusive lock can durably create and replace files directly inside that session's directory and move the directory while it holds the lock. The lock still excludes every other exclusive or shared Signet lock on that session. A shared lock admits other shared locks, excludes an exclusive lock and permits no replacement inside the directory. | Test |
| FR-018-AC-21 | On Windows, every path that Signet gives to an OpenSSH child, as an argument or as the provider helper, is in the ordinary drive or network form that OpenSSH opens and names the same file. A path that has no equal ordinary form is passed unchanged. | Test |

## Dependencies

Before adoption, reconcile the changes listed in ADR-007 with the owning
requirements, types, lifecycle models and path matrix. Apply NFR-002 to all
automated evidence. Real hardware qualification remains separate.
