---
id: FR-004
title: Durable operations
type: FR
relationships:
  - target: ix://agent-ix/signet/US-001
    type: satisfies
---
# FR-004: Durable operations

## Description

When an operation is started or resumed, Signet SHALL reconcile private versioned session records and exact owned artifacts without implicit replay.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-004-AC-1 | Session and operation UUIDs, exact signer identity/fingerprint, tool/provider provenance, expected artifact names, exits, private verification output and pending human action persist atomically. | Test |
| FR-004-AC-2 | An interrupted create with or without artifacts never auto-creates or overwrites a key; an interrupted sign never auto-signs on resume. | Test |
| FR-004-AC-3 | Existing signatures are reverified before verified state; changed request/key/signature artifacts and identity mismatch refuse. | Test |
| FR-004-AC-4 | Kernel locking excludes simultaneous mutation/resume and releases on process death. | Test |
| FR-004-AC-5 | Operator action is a bounded enum separate from command outcome; an unknown action stays unknown even after successful verification. | Test |
| FR-004-AC-6 | Unsupported record versions, unknown fields, symlink artifacts and out-of-session paths refuse. | Test |

## Dependencies

[Operator need](../usecase/US-001-signing.md); OpenSSH and the shared Signet statement/session types.
