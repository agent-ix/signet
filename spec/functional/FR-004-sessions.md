---
id: FR-004
title: Durable operations
type: FR
relationships:
  - target: ix://agent-ix/signet/US-001
    type: satisfies
  - target: ix://agent-ix/signet/signet_operation_process
    type: references
  - target: ix://agent-ix/signet/signet_signing_machine
    type: references
  - target: ix://agent-ix/signet/signet_session_contract
    type: references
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
| FR-004-AC-7 | One typed transition definition guards stage changes by operation kind and event. Only not_started can begin; enrollment cannot become signature-verified, signing cannot publish enrollment, and no observed/unknown/terminal state can begin again. Forbidden events leave the checkpoint unchanged. | Test |
| FR-004-AC-8 | A persisted artifact manifest names only fixed session-relative request, signature, key and public-key artifacts appropriate to the operation. Request digest, selected identity and tool/provider references cannot change after selection; once observed, public-key and signature digests cannot change. Resume refuses removed or changed observed artifacts. | Test |
| FR-004-AC-9 | Reconciliation preserves command exit and operator report. No-artifact reconciliation leaves a never-started operation not_started, marks an attempted operation unknown_interaction, and refuses disappearance of an observed artifact. Verified signatures are rechecked without nonce consumption; enrollment publication requires a ready_to_publish identity and finishes published. | Test |
| FR-004-AC-10 | Before writing any policy bytes publication persists a publishing checkpoint containing immutable exact policy directory, identity and expected policy digest. Resume recognizes only those exact bytes; partial publication remains publishing without writes, and an explicit continuation can create only absent matching artifacts at that same destination. Changed bytes or another destination refuse without overwrite. | Test |
| FR-004-AC-11 | Open/save refuse verified checkpoints without matching signature digest, successful exact-key verification evidence and existing immutable artifacts. Published checkpoints require matching publication/enrollment digest binding and exact existing policy artifacts. Command exit and operator report remain independent of these terminal evidence checks. | Test |
| FR-004-AC-12 | The exact-request claim is durable before its session becomes signable. Signing requires that private claim to name this exact session; absent, malformed or another session's claim refuses before a child starts. An interrupted reservation never authorizes a second signer. | Test |

## Dependencies

[Operator need](../usecase/US-001-signing.md); OpenSSH and the shared Signet statement/session types.
