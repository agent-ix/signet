---
id: FR-004
title: Durable operations
type: FR
relationships:
  - target: ix://agent-ix/signet/US-001
    type: satisfies
  - target: ix://agent-ix/signet/signet_attempt_process
    type: references
  - target: ix://agent-ix/signet/signet_signing_machine
    type: references
  - target: ix://agent-ix/signet/signet_session_contract
    type: references
  - target: ix://agent-ix/signet/signet_key_capability_machine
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
| FR-004-AC-7 | One typed transition definition guards stage changes by operation kind and event. Only not_started can begin; enrollment cannot become signature-verified, signing cannot publish enrollment, and no observed, unknown or terminal state can begin again except through the signing retry of FR-004-AC-21. Forbidden events leave the checkpoint unchanged. | Test |
| FR-004-AC-8 | A persisted artifact manifest names only fixed session-relative request, signature, key and public-key artifacts appropriate to the operation. Request digest, selected identity and tool/provider references cannot change after selection; once observed, public-key and signature digests cannot change. Resume refuses removed or changed observed artifacts. | Test |
| FR-004-AC-9 | Reconciliation preserves command exit and operator report. No-artifact reconciliation leaves a never-started operation not_started, marks an attempted operation unknown_interaction, and refuses disappearance of an observed artifact. Verified signatures are rechecked without nonce consumption and without writing, and no later observation moves a verified session; enrollment publication requires a ready_to_publish identity and finishes published. | Test |
| FR-004-AC-10 | Before writing any policy bytes publication persists a publishing checkpoint containing immutable exact policy directory, identity and expected policy digest. Resume recognizes only those exact bytes; partial publication remains publishing without writes, and an explicit continuation can create only absent matching artifacts at that same destination. Changed bytes or another destination refuse without overwrite. | Test |
| FR-004-AC-11 | Open/save refuse verified checkpoints without matching signature digest, successful exact-key verification evidence and existing immutable artifacts. Published checkpoints require matching publication/enrollment digest binding and exact existing policy artifacts. Command exit and operator report remain independent of these terminal evidence checks. | Test |
| FR-004-AC-12 | The exact-request claim is durable before its session becomes signable. Signing requires that private claim to name this exact session; absent, malformed or another session's claim refuses before a child starts. An interrupted reservation never authorizes a second signer: a claim is replaced only under the request lock and only when the session it names exists neither among live nor archived sessions. | Test |
| FR-004-AC-13 | A signing request is refused for a signer capability that is not available before any request claim or session is created. The shared signing preflight refuses the same way, leaving an existing session not_started with no child started and no PIN or touch prompt. | Test |
| FR-004-AC-14 | Resume, export, status, enrollment publication and completion of an already admitted attempt require no signer capability. | Test |
| FR-004-AC-15 | Creating a signing operation, beginning it and retrying it refuse a request whose acceptance window is closed, using the clock read inside the commit that creates, begins or retries; a window that closes between preparation and commit refuses. | Test |
| FR-004-AC-16 | Every signing and generation refusal that needs no child process is decided before the begin transition. A spawn failure returns the operation to not_started, with a new operation id, in the same invocation; reconciliation never emits that transition. | Test |
| FR-004-AC-17 | A session, its payload, its request claim and each policy file each appear complete or not at all; interruption at any write, including between the claim and the session, leaves a state from which the same operation succeeds or an offered operation continues. | Test |
| FR-004-AC-18 | A signature present on a not_started signing session refuses both signing and reconciliation as an artifact conflict that names the file and the manual reset; no transition is attempted. | Test |
| FR-004-AC-19 | The exact tool provenance guard applies to begin, import and publication. Reconciliation and export of existing artifacts verify with the currently selected tool and record which tool made the observation. | Test |
| FR-004-AC-20 | An operator report is admitted only for an operation that has begun; a new operation records unknown. | Test |
| FR-004-AC-21 | A signing session in observed_failure or unknown_interaction returns to not_started only on an explicit human retry, while the request window is open, the claim is owned and no signature file exists. The same save assigns a new operation id. No resume, reconciliation, timer or loop retries. | Test |
| FR-004-AC-22 | Archive moves a whole session directory out of the listing under the session lock, changes no byte inside it, keeps its request claim and touches no key or policy. It is offered as the offered-operations table states, including for an unreadable session, and is refused while an attempt or publication is in progress. | Test |

## Dependencies

[Operator need](../usecase/US-001-signing.md); OpenSSH and the shared Signet statement/session types.
