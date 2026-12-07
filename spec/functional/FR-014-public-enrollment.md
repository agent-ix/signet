---
id: FR-014
title: Public enrollment hand-over
type: FR
relationships:
  - {target: 'ix://agent-ix/signet/US-001', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-010', type: satisfies}
  - {target: 'ix://agent-ix/signet/signet_type_publicenrollment', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_publickey', type: references}
  - {target: 'ix://agent-ix/signet/signet_local_policy_machine', type: references}
---
# FR-014: Public enrollment hand-over

## Description

When an approver's identity is to be trusted by a receiver, Signet SHALL carry it as a public enrollment the receiver confirms into its own policy.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-014-AC-1 | `trust export` writes, from a configured signer policy to a fresh file, the PublicEnrollment version 2: the principal and, for each key in key order, role, mode, key type, declared class, fingerprint and the exact allowed-signers line. It holds no handle, key file path, native identity reference or other local path, and two exports of one policy are byte-identical. | Test |
| FR-014-AC-2 | `trust import` creates a verifier policy in a fresh directory only when the receiver supplies an expected fingerprint for every key of the file and no other, and the expected mode of the primary, a companion's mode being software, each equal to the file's key of that role, each allowed-signers line names the principal, the selected tool reports that fingerprint and that key type for its key, and the key list obeys the role and never-sole rules of FR-015. Any mismatch, unknown field or oversize input writes nothing. | Test |
| FR-014-AC-3 | A verifier policy authorizes verification and acceptance, with the required flags of its mode, and never signing, enrollment or publication. | Test |
| FR-014-AC-4 | An interrupted import leaves a state from which repeating it with the same file creates only the missing exact file; different content in an existing file refuses without overwriting. | Test |
| FR-014-AC-5 | Before confirming an import, either interface shows the principal and, for each key, its role, fingerprint, mode, key type, Tier and what that mode promises and does not promise. The file carries no authority of its own: the receiver obtains every expected fingerprint separately from the file. | Test |

## Dependencies

[Operator need](../usecase/US-001-signing.md); [local policy](../objects/signet-local-policy-machine.md).
