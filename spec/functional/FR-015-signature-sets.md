---
id: FR-015
title: Key types, roles and signature sets
type: FR
relationships:
  - {target: 'ix://agent-ix/signet/US-001', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-003', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-006', type: satisfies}
  - {target: 'ix://agent-ix/signet/signet_type_keytype', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keyrole', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_signermode', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_enrollment', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_publicenrollment', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_statement', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_response', type: references}
  - {target: 'ix://agent-ix/signet/signet_enrollment_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_signing_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
---
# FR-015: Key types, roles and signature sets

## Description

When an operator enrolls keys or signs a request, Signet SHALL keep each key's type, mode, class and role as separate data and sign the same request bytes once with every enrolled key.

## Key Types by Mode

The core holds this table as data. A key type and a mode are separate fields of every key; the only derivation between them is the default key type used when the operator names none.

| Mode | Admitted key types | Default key type | Declared classes | Roles |
|---|---|---|---|---|
| software | ed25519, ecdsa, mldsa44_ed25519, mldsa87_p384 | ed25519 (primary), mldsa44_ed25519 (companion) | software | primary; companion with a post_quantum_dual type only |
| yubikey_touch, yubikey_uv, yubikey_no_touch | ed25519_sk, ecdsa384_sk | ed25519_sk | yubikey_fido2, windows_hello_tpm | primary |
| macos_native | ecdsa_sk | ecdsa_sk | macos_se_biometric | primary, always with a companion |

Generation offers ed25519, mldsa44_ed25519, mldsa87_p384, ed25519_sk and ecdsa384_sk. `ecdsa` is admitted only for the existing key of the agent qualification route of FR-011, which `ssh-keygen` does not generate. Dual mode is a hardware primary (a yubikey mode or macos_native) with a software companion.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-015-AC-1 | Enrollment records, for every key, its role, mode, key type and declared class as separate fields of Enrollment version 2. A key type the mode does not admit, a class the mode does not declare, a rejected-tier key type, a second key of one role, a companion beside a software primary, or a companion whose key type is not post_quantum_dual refuses with code invalid and layer request before any session exists. Without an operator choice the key type is the mode's default from the table. | Test |
| FR-015-AC-2 | An enrollment whose primary has mode macos_native, or declared class macos_se_biometric or windows_hello_tpm, refuses with code invalid and layer request before any session exists unless it also has a companion. No default, preselection or setup recommendation chooses macos_native, macos_se_biometric or windows_hello_tpm. | Test |
| FR-015-AC-3 | The ordered key list of an enrollment, being role, mode, key type and class of each key, is fixed in the session record at creation and never changes. Keys are generated or imported one step per key in that order, the companion first and the primary last, each step requiring the KeyCapability of its own key's type and mode. | Test |
| FR-015-AC-4 | An identity is recorded for a step only when the key type the selected tool reads from its public key equals the step's planned key type; a different type refuses with code identity and layer identity and records nothing. | Test |
| FR-015-AC-5 | A companion identity is recorded only when `ssh-keygen -y -P "" -f` on its private key file fails with OpenSSH's incorrect-passphrase line, showing the file does not open without a passphrase. A companion that opens with an empty passphrase refuses with code identity and layer identity, and the session is reconciled or archived. | Test |
| FR-015-AC-6 | Publication writes one allowed-signers line per key, each naming the enrollment principal, in key order, and an Enrollment version 2 bound to those exact bytes. Trust export writes PublicEnrollment version 2 with one PublicKey per key in the same order. | Test |
| FR-015-AC-7 | A Statement version 2 names in `signers` every key of the signer's enrollment, in key order, with its role, key type and fingerprint. Importing a Request whose signers differ from the signer's enrollment in any key, field or order refuses with code identity and layer identity before any claim or session exists. | Test |
| FR-015-AC-8 | Every signature of a set is made over the same RFC8785 bytes of the whole Request in the purpose namespace. A signing step begins only after every earlier step's signature verified and its digest was saved; the primary step is always last. | Test |
| FR-015-AC-9 | A step's signature verifies only when the observed fingerprint is the fingerprint enrolled for that step's role and the observed key type is that role's enrolled key type. The required flags are those of the primary's mode for the primary and none for the companion. A valid signature by one enrolled key presented for the other role refuses. | Test |
| FR-015-AC-10 | A Response version 2 is written only from a signing session in verified and holds one SignatureEntry per statement signer, in signer order. A session in partially_signed or any earlier stage writes no Response, no evidence export and no file holding fewer signatures than the statement names. | Test |
| FR-015-AC-11 | No code path derives a key type from a mode, a mode from a key type, or a tier from a class, except the default key type of the table above. | Inspection |

## Dependencies

[Enrollment](FR-005-enrollment.md) and [sessions](FR-004-sessions.md) own the lifecycles these keys run through. [Verifier policy](FR-016-verifier-policy.md) and [graded acceptance](FR-017-graded-acceptance.md) consume the recorded key types. [ADR-005](../architecture/ADR-005-signature-sets-and-dual-mode.md) records the decisions.
