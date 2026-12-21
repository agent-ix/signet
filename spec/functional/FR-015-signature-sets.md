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

| Mode | Declared class | Admitted key types | Default key type | Roles |
|---|---|---|---|---|
| software | software | ed25519, ecdsa, mldsa44_ed25519 | ed25519 (primary), mldsa44_ed25519 (companion) | primary; companion with mldsa44_ed25519 only |
| yubikey_touch, yubikey_uv, yubikey_no_touch | yubikey_fido2 | ed25519_sk, ecdsa384_sk | ed25519_sk | primary |
| yubikey_touch, yubikey_uv, yubikey_no_touch | windows_hello_tpm | ecdsa_sk | ecdsa_sk | primary, always with a companion |
| macos_native | macos_se_biometric | ecdsa_sk | ecdsa_sk | primary, always with a companion |
| linux_fingerprint | linux_tpm | ecdsa | ecdsa | primary, always with a companion |
| windows_hello | windows_platform | ecdsa_sk | ecdsa_sk | primary, always with a companion |

A key's mode and declared class together select one row; a class its mode does not list refuses. The Windows OpenSSH declaration remains distinct from a Windows platform WebAuthn credential. Both use the P-256 security key wire type. Only the latter requires Signet's WebAuthn client data checks.

Generation offers ed25519, mldsa44_ed25519, ed25519_sk, ecdsa_sk and ecdsa384_sk, each only where the key capability machine answers `available` for the selected tool. Plain P-256 is allowed for the existing FR-011 agent key and for the FR-018 Linux broker key. OpenSSH never generates these keys. Dual mode pairs a hardware primary with a software companion.

`mldsa87_p384` is a KeyType value with its tier only so the shared types need no change when OpenSSH releases it. No mode admits it: it is never generated, enrolled, a companion or a signature Signet verifies, and the capability report states it as the tool answers. `ecdsa384_sk` is admitted for yubikey_fido2, but no released OpenSSH, 10.6p2 included, recognizes it, so its capability is `unsupported` and its enrollment refuses as unavailable. Until a released OpenSSH generates it, no enrollable key has tier classical_384, and a receiver's minimum tier classical_384 is met only through a post-quantum companion.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-015-AC-1 | Enrollment records, for every key, its role, mode, key type and declared class as separate fields of Enrollment version 2. A key type the mode and class row does not admit, a class the mode does not declare, a rejected-tier key type, mldsa87_p384, a second key of one role, a companion beside a software primary, or a companion whose key type is not mldsa44_ed25519 refuses with code invalid and layer request before any session exists, and so does a generation plan naming ecdsa outside linux_fingerprint. When an enrollment plan omits the key type, the core uses the mode's default from the table. The TUI preselects a hybrid software key with post-quantum protection enabled under FR-007-AC-5. | Test |
| FR-015-AC-2 | An enrollment whose primary has mode macos_native, linux_fingerprint or windows_hello, or declared class macos_se_biometric, linux_tpm, windows_platform or windows_hello_tpm, refuses with code invalid and layer request before any session exists unless it also has a companion. No default, preselection or setup recommendation chooses a mode or class that requires a companion. | Test |
| FR-015-AC-3 | The ordered key list of an enrollment, being role, mode, key type and class of each key, is fixed in the session record at creation and never changes. Keys are generated or imported one step per key in that order, the companion first and the primary last, each step requiring the KeyCapability of its own key's type and mode. | Test |
| FR-015-AC-4 | An identity is recorded for a step only when the key type the selected tool reads from its public key equals the step's planned key type; a different type refuses with code identity and layer identity and records nothing. | Test |
| FR-015-AC-5 | Legacy enrollment records a companion identity only when `ssh-keygen -y -P "" -f` on its private key file fails with OpenSSH's incorrect-passphrase line. A companion that opens with an empty passphrase refuses with code identity and layer identity, and the session is reconciled or archived. Integrated registration requires NFR-001-AC-5 for every generated key. | Test |
| FR-015-AC-6 | New enrollment publication writes one allowed-signers line per key, each naming the enrollment principal, in key order, and an Enrollment version 2 bound to those exact bytes. The canonical line is `<principal> namespaces="git,signet.ea-approval.v2,signet.manual-attestation.v2,signet.relay-instruction.v2,signet.cli-approval.v2,signet.release.v2,signet.package.v2,engineering-assurance-second-signature" <OpenSSH type name of the key type> <canonical base64>`, with no other option and no comment. Reading and trust export also accept the prior exact v2 line with both new namespaces absent, retaining its exact bytes and authority. An Enrollment or PublicEnrollment holding any other line refuses. OpenSSH verifies `engineering-assurance-second-signature` against either line and refuses a signature in a namespace the line does not name. Trust export writes PublicEnrollment version 2 with one PublicKey per key in the same order. | Test |
| FR-015-AC-7 | A Statement version 2 names in `signers` every key of the signer's enrollment, in key order, with its role, key type and fingerprint. Importing a Request whose signers differ from the signer's enrollment in any key, field or order refuses with code identity and layer identity before any claim or session exists. | Test |
| FR-015-AC-8 | Every signature of a set is made over the same RFC8785 bytes of the whole Request in the purpose namespace. A signing step begins only after every earlier step's signature verified and its digest was saved; the primary step is always last. | Test |
| FR-015-AC-9 | A step's signature verifies only when the observed fingerprint is the fingerprint enrolled for that step's role and the observed key type is that role's enrolled key type. The required flags are those of the primary's mode for the primary and none for the companion. A valid signature by one enrolled key presented for the other role refuses. | Test |
| FR-015-AC-10 | A Response version 2 is written only from a signing session in verified and holds one SignatureEntry per statement signer, in signer order. A session in partially_signed or any earlier stage writes no Response, no evidence export and no file holding fewer signatures than the statement names. | Test |
| FR-015-AC-11 | No code path derives a key type from a mode, a mode from a key type, or a tier from a class, except the default key type of the table above. | Inspection |

## Dependencies

[Enrollment](FR-005-enrollment.md) and [sessions](FR-004-sessions.md) own the lifecycles these keys run through. [Verifier policy](FR-016-verifier-policy.md) and [graded acceptance](FR-017-graded-acceptance.md) consume the recorded key types. [ADR-005](../architecture/ADR-005-signature-sets-and-dual-mode.md) records the decisions.
