---
id: FR-014
title: Public enrollment hand-over
type: FR
relationships:
  - {target: 'ix://agent-ix/signet/US-001', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-010', type: satisfies}
  - {target: 'ix://agent-ix/signet/signet_type_publicenrollment', type: references}
  - {target: 'ix://agent-ix/signet/signet_local_policy_machine', type: references}
---
# FR-014: Public enrollment hand-over

## Description

When an approver's identity is to be trusted by a receiver, Signet SHALL carry it as a public enrollment the receiver confirms into its own policy.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-014-AC-1 | `trust export` writes, from a configured signer policy to a fresh file, the PublicEnrollment: principal, fingerprint, mode, declared class and the exact allowed-signers line. It holds no handle, key file path, native identity reference or other local path, and two exports of one policy are byte-identical. | Test |
| FR-014-AC-2 | `trust import` creates a verifier policy in a fresh directory only when the receiver supplies the expected fingerprint and mode, both equal the file's, the allowed-signers line names that principal and the selected tool reports that fingerprint for its key. Any mismatch, unknown field or oversize input writes nothing. | Test |
| FR-014-AC-3 | A verifier policy authorizes verification and acceptance, with the required flags of its mode, and never signing, enrollment or publication. | Test |
| FR-014-AC-4 | An interrupted import leaves a state from which repeating it with the same file creates only the missing exact file; different content in an existing file refuses without overwriting. | Test |
| FR-014-AC-5 | Before confirming an import, either interface shows the principal, fingerprint, mode and what that mode promises and does not promise. The file carries no authority of its own: the receiver obtains the expected fingerprint separately from the file. | Test |

## Dependencies

[Operator need](../usecase/US-001-signing.md); [local policy](../objects/signet-local-policy-machine.md).
