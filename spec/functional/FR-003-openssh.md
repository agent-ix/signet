---
id: FR-003
title: OpenSSH evidence boundary
type: FR
relationships:
  - target: ix://agent-ix/signet/US-001
    type: satisfies
  - {target: 'ix://agent-ix/signet/signet_type_authenticatorclass', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_flags', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keytype', type: references}
  - {target: 'ix://agent-ix/signet/signet_session_contract', type: references}
  - {target: 'ix://agent-ix/signet/signet_key_capability_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_acceptance_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_authenticatorenrollment', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_authenticatordeclaration', type: references}
---
# FR-003: OpenSSH evidence boundary

## Description

When using the OpenSSH-backed adapter, Signet SHALL delegate SSH formats and cryptography to OpenSSH and report independent observations. A receiver-selected in-process provider owns SSHSIG parsing, cryptographic verification, trust evaluation and structured observation. Signet retains response admission, identity binding to receiver enrollment, required-flag evaluation and grading on both routes.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-003-AC-1 | A real software OpenSSH sign/verify roundtrip succeeds; modified message/signature and wrong namespace fail cryptography. | Test |
| FR-003-AC-2 | A signature is trusted only when `-Y verify` exits zero for the principal and the fingerprint of its unique successful stdout record equals both the fingerprint of the successful `-Y check-novalidate` record and the fingerprint independently enrolled; any mismatch refuses. | Test |
| FR-003-AC-3 | Exact OpenSSH diagnostic records preserve flags unknown versus 00, UP 01, UV 05 and native 21; ambiguous/malformed records remain unknown. | Test |
| FR-003-AC-4 | Declared authenticator class, signature validity, principal trust, UP, UV, renderer binding and helper/display trust remain separate observations; and_pin means UV by PIN or biometric. Product verification and acceptance additionally require the flags of FR-003-AC-14. | Test |
| FR-003-AC-5 | Verification commands have a deadline and output bound; missing tool, timeout and oversized output return explicit failure without cryptographic success. A verification run that a signal ended, or that exits nonzero without OpenSSH's own `Could not verify signature.` line, is a tool failure without an observation, not an invalid signature. | Test |
| FR-003-AC-6 | Raw verification API accepts original payload and namespace for future EA extraction; no key/signature/certificate parser is added. | Test |
| FR-003-AC-7 | Raw observation requires no expected fingerprint and preserves independent check/trust exits, stdout, stderr and flags. Successful trust verification remains successful if fingerprint lookup is missing/ambiguous; product statement acceptance separately requires its exact expected fingerprint. Raw principal input accepts existing EA literal principals, including spaces/Unicode, subject only to nonempty, NUL-free bounded process arguments. | Test |
| FR-003-AC-8 | The EA-compatible successful-output observer derives gesture independently of fingerprint. It uses the first valid flags diagnostic, skipping malformed records; later duplicates do not replace that first value. Its auxiliary-run adapter yields none gesture/no fingerprint on failed trust verification, regardless of raw check flags. The strict product Flags observer continues to treat multiple matching records as unknown. | Test |
| FR-003-AC-9 | Signet owns the shared EA-readable AuthenticatorClass including windows_hello_tpm, AuthenticatorEnrollmentEntry, AuthenticatorEnrollment protocol engineering-assurance.authenticator-enrollment/v2 and AuthenticatorDeclaration. Every entry records principal, role, key type, fingerprint and declared class; a declaration records role and key type beside its existing fields, and `enrollment_commit` is omitted when absent. Digest-bound metadata allows at most 4096 unique canonical fingerprint entries, one primary and at most one mldsa44_ed25519 companion per principal, and a companion for every macos_se_biometric or windows_hello_tpm primary. Protocol v1, an unknown field or a broken rule refuses. The private signer Enrollment remains a different type. | Test |
| FR-003-AC-10 | Shared error catalog includes biometric_lockout as a stable refusal. A native operation started without a confirmed result maps to OutcomeUnknown/unknown_interaction and has no automatic retry transition. This seam does not enable an unqualified helper or claim trusted display or exact-build attestation. | Test |
| FR-003-AC-11 | A successful record of `-Y check-novalidate` or of `-Y verify` yields a fingerprint and a key type only for an exact, case-sensitive OpenSSH short key type name of the shared KeyType definition: RSA, DSA, ECDSA, ED25519, ED25519-SK, ECDSA-SK, ECDSA384-SK, MLDSA44-ED25519 and each name's -CERT form. Any other name, including MLDSA87-P384, yields neither. The observed key type and fingerprint of a signature are those of its successful `-Y check-novalidate` record, which OpenSSH writes whether or not the key is trusted: the key type is the KeyType of that name, a -CERT name giving its key type. Signet itself uses the `-Y verify` record for trust alone; FR-003-AC-15 states what a consumer reads from it. Flags extraction does not depend on key type. | Test |
| FR-003-AC-12 | Verification is refused as unavailable only from trusted input, before any verification command: the caller's expected key type is not observed as supported by the selected ssh-keygen, or, for an imported identity, the tool cannot read the enrolled public key file that is present. Product callers take the expected type of each role from the receiver's enrollment, never from the mode. The refusal names the tool path and missing capability. With a supported expected type, every failure that OpenSSH itself reports, including a signature that names a key type the tool cannot handle or that imitates tool diagnostics, is a verification failure whose observation is retained. Signature-controlled output never selects an error code, and raw observation without an expected identity makes no availability claim. | Test |
| FR-003-AC-13 | Verification and raw observation never ask for or require a FIDO provider or helper. Their capability input is the TypeRecognition of the key type, built from the tool's answer about the type alone: a recognized security-key type is admitted, including by a tool whose KeyCapability for that type is no_fido_provider or undetermined. | Test |
| FR-003-AC-14 | A signing step of the primary key verifies, and a receiver grades a set approved, only when the primary signature's successful trust verification run (`-Y verify`) reports every flag the primary's enrolled mode requires: none for software and yubikey_no_touch, UP for yubikey_touch and macos_native, UP and UV for yubikey_uv. The mode comes from the verifying side's own enrollment, never from the Request or Response. A companion signature requires no flag. Unknown flags satisfy no requirement; the refusal has code presence and names the mode, the required flags and the observed flags. | Test |
| FR-003-AC-15 | A public reader, available with default features off, takes the standard output of a successful principal-bound `-Y verify` run, the principal and the namespace, and yields the key type and fingerprint of its unique successful record, as FR-003-AC-11 names them. It reads the record of a tag signature and the record git reports for a commit signature (`%GG`, which may carry further diagnostic lines). No success record, more than one, a record of another principal or namespace, or a check record yields nothing. The caller establishes that the run succeeded. The reader and `successful_fingerprint` read the record with one parser, and the reader does not change the observed key type of FR-017-AC-3. | Test |

## Dependencies

[Operator need](../usecase/US-001-signing.md); OpenSSH and the shared Signet statement/session types.
