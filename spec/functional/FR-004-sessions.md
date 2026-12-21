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
| FR-004-AC-7 | One typed transition definition guards stage changes by operation kind and event. Only not_started, and for a later step partially_signed or partially_enrolled, can begin; enrollment cannot become signature-verified, signing cannot publish enrollment, and no observed, unknown or terminal state can begin again except through the signing retry of FR-004-AC-21. Forbidden events leave the checkpoint unchanged. | Test |
| FR-004-AC-8 | A persisted artifact manifest names only fixed session-relative artifacts of its operation: the key and public key of each generated key for enrollment; for signing, the request and signature of each attempt, in a directory named by that attempt's operation id, with the step list naming the attempt whose signature verified each step. Request digest, selected identity and tool/provider references cannot change after selection; once observed, public-key and signature digests cannot change. Resume refuses removed or changed observed artifacts. | Test |
| FR-004-AC-9 | Reconciliation preserves command exit and operator report. No-artifact reconciliation leaves a never-started operation not_started, marks an attempted operation unknown_interaction except that an observed failure stays observed_failure, and refuses disappearance of an observed artifact. Verified signatures are rechecked without nonce consumption and without writing, and no later observation moves a verified session; enrollment publication requires a ready_to_publish identity and finishes published. | Test |
| FR-004-AC-10 | Before writing any policy bytes publication persists a publishing checkpoint containing immutable exact policy directory, identity and expected policy digest. Resume recognizes only those exact bytes; partial publication remains publishing without writes, and an explicit continuation can create only absent matching artifacts at that same destination. Changed bytes or another destination refuse without overwrite. | Test |
| FR-004-AC-11 | Open/save refuse verified checkpoints without matching signature digest, successful exact-key verification evidence and existing immutable artifacts. Published checkpoints require matching publication/enrollment digest binding and exact existing policy artifacts. Command exit and operator report remain independent of these terminal evidence checks. | Test |
| FR-004-AC-12 | A signing session is created only from a Request, and its exact-request claim is durable before the session becomes signable. Signing requires that private claim to name this exact session; absent, malformed or another session's claim refuses before a child starts. An interrupted reservation never authorizes a second signer: a claim is replaced only under the request lock and only when the session it names exists neither among live nor archived sessions. | Test |
| FR-004-AC-13 | Importing a Request into a signing session refuses an unavailable signer capability for any of its keys, or a Request that does not name the enrolled principal and, in `signers`, exactly the enrolled keys in key order, before any claim or session is created. The signing preflight refuses the same way for an existing session, leaving it not_started with no child started and no PIN or touch prompt. | Test |
| FR-004-AC-14 | Resume, export, status, enrollment publication and completion of an already admitted attempt require no signer capability. | Test |
| FR-004-AC-15 | Importing a Request, beginning and retrying refuse a request whose acceptance window is closed, using the clock read inside the commit that imports, begins or retries; a window that closes between preparation and commit refuses. The wait for a signing child ends no later than the window closes, so a prompt left open cannot be answered after expiry. | Test |
| FR-004-AC-16 | Every signing and generation refusal that needs no child process is decided before the begin transition. A spawn failure returns the operation to not_started, with a new operation id, in the same invocation; reconciliation never emits that transition. A child not spawned because the window closed after the begin save is reported policy/request, otherwise unavailable/tool. | Test |
| FR-004-AC-17 | A request file, a session, its payload, its request claim and each policy file each appear complete or not at all; interruption at any write, including between the claim and the session, leaves a state from which the same operation succeeds or an offered operation continues. | Test |
| FR-004-AC-18 | A signature present at the current attempt's path before begin refuses both signing and reconciliation as an artifact conflict that names the file; no transition is attempted and the way out is archive. | Test |
| FR-004-AC-19 | The exact tool provenance guard applies to begin, import and publication. Reconciliation and export of existing artifacts verify with the currently selected tool and report in the returned observation which tool made it. | Test |
| FR-004-AC-20 | An operator report is admitted only for an attempt that has begun. Each step records its own action: a report addresses the current step's attempt when it has begun, else the last completed step; a new attempt records unknown. | Test |
| FR-004-AC-21 | A signing session in observed_failure or unknown_interaction returns to not_started, or for a later step to partially_signed, only on an explicit human retry, while the request window is open, the claim is owned and the current attempt has no signature. The same save assigns a new operation id, whose attempt has its own request and signature paths; nothing an earlier attempt writes afterwards is read or can replace them. A retry repeats only the current step and keeps every earlier verified step. An attempt with a signature, including a refused one, cannot be retried. No resume, reconciliation, timer or loop retries. | Test |
| FR-004-AC-22 | Archive moves a whole session directory out of the listing under the session lock in one atomic step, changes no byte inside it, keeps its request claim and touches no key or policy. A process that opened the session before it was archived and locks it afterwards finds that the live path no longer names that directory, refuses and writes nothing. It is offered as the offered-operations table states, including for an unreadable session and for an enrollment in publishing, and is refused while an attempt is awaiting_human. Archiving a publication that left its policy directory incomplete leaves that directory for the manual reset. An enrollment whose policy directory is configured and signs with keys held inside the session is refused policy/policy and stays where it is: moving it would remove the keys that policy names. | Test |
| FR-004-AC-23 | Creating a request turns a strict statement into a Request written to a fresh file. It requires no signer capability, local identity, policy or session, binds nothing in the local home, makes no claim and refuses a closed window. | Test |
| FR-004-AC-24 | A signing session that stops between two signatures, at any write, is left in awaiting_human, observed_success, observed_failure, unknown_interaction or partially_signed for its current step, each with the onward or archive operation the offered-operations table names; no state between two signatures writes a Response or other output carrying the earlier signature alone. | Test |
| FR-004-AC-25 | A dual enrollment that stops between two keys, at any write, is left in partially_enrolled or a stage of its current step, offering the next key, reconcile or archive; nothing is published until every key's identity is recorded. | Test |
| FR-004-AC-26 | A reconciliation or work-ticket completion made after the request window has closed never records a signing session verified: the signature file is kept, no Response or evidence is produced, the refusal is policy/request and the session offers archive. | Test |
| FR-004-AC-27 | Integrated enrollment uses session version 3 and the exact immutable profile integrated_registration. Records live under integrated-registration at Signet home with integrated-prefixed UUID directories. Legacy listing, resume, publication and archive cannot address them. The ordered plan and destination survive restart. Archive records an outcome in place preserving published role paths. | Test |
| FR-004-AC-28 | Before generation or verification is released, the session durably saves the attempt, unique scope and qualified gated binding. Crash, timeout and cancellation leave an unresolved operation blocked until positive proof of absence or verified exit and reap. A role with an attempted generation cannot be generated again. | Test |
| FR-004-AC-29 | The encrypted key, exact public bytes and sealed manifest commit as one fresh durable role directory. The manifest binds attempt, role, worker provenance and both digests. The durable attempt binds the namespace list before worker launch. Recovery checks bindings, private modes and contents through checked directory handles. A recorded seal must match its exact recorded digest. An unrecorded seal must match the authority bound in its attempt. If an old attempt lacks this binding and has no recorded seal digest, recovery refuses and the operator must archive it and restart. Missing or invalid seals cannot advance. Native import retains its exact-reference atomic save and starts after validating the companion seal. | Test |
| FR-004-AC-30 | Before policy writes, integrated publication durably creates the destination lock and saves an intent binding the original checked destination and exact identity digest. Publication verifies the selected tool and recorded identities under FR-004-AC-19 and requires no generation facility under FR-004-AC-14. Observation advances only when both intended files match. Explicit continuation creates only missing intended files without replacement and refuses conflicts before writing. | Test |

The version 2 begin, stage and archive rules in FR-004-AC-16, FR-004-AC-22 and
FR-004-AC-25 apply to legacy enrollment. Integrated registration uses
FR-004-AC-27 through FR-004-AC-30.

## Dependencies

[Operator need](../usecase/US-001-signing.md); OpenSSH and the shared Signet statement/session types.
