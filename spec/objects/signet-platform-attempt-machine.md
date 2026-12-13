---
id: signet_platform_attempt_machine
title: SignetPlatformAttempt
type: state_machine
object: state_machine
relationships:
  - {target: 'ix://agent-ix/signet/signet_signing_machine', type: references}
  - {target: 'ix://agent-ix/signet/FR-018', type: references}
---
# SignetPlatformAttempt

Proposed for [FR-018](../functional/FR-018-platform-signing.md). One invocation
of a platform primary after the companion step. The [signing machine](signet-signing-machine.md)
owns all durable transitions. This local machine coordinates one attempt and
never restores authority from disk. A new attempt gets a fresh instance.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| begin_saved | Boolean | 1..1 | |
| selection_current | Boolean | 1..1 | |
| companion_verified | Boolean | 1..1 | |
| live | Boolean | 1..1 | |
| reply_bound | Boolean | 1..1 | |
| verification_passed | Boolean | 1..1 | |
| verification_finished | Boolean | 1..1 | |
| refusal_certain | Boolean | 1..1 | |

## Field Rules

- `begin_saved` means the core committed Begin for this primary and issued the exclusive ticket.
- `selection_current` means session, operation, canonical input, claim, policy, tool and key still match the admitted selection.
- `companion_verified` requires a verified earlier step with its exact artifact unchanged.
- `live` requires cancellation to be absent and both deadline and request window open.
- `reply_bound` means an authenticated signature candidate belongs to this invocation and matches its platform contract.
- `verification_passed` requires common verification of the full set including type, trust and required flags.
- `verification_finished` requires a definitive decision from the common verifier. An unavailable verifier or interrupted run leaves it false.
- `refusal_certain` means an authenticated terminal failure for this operation with no signature possible.

## Invariants

### DispatchGuard

```quire
self.begin_saved and self.selection_current and self.companion_verified and self.live
```

### ReplyGuard

```quire
self.begin_saved and self.selection_current and self.companion_verified and self.live and self.reply_bound and not self.refusal_certain
```

### CompleteGuard

```quire
self.begin_saved and self.selection_current and self.companion_verified and self.live and self.reply_bound and self.verification_finished and self.verification_passed and not self.refusal_certain
```

### RejectionGuard

```quire
self.begin_saved and self.selection_current and self.companion_verified and self.live and self.reply_bound and self.verification_finished and not self.verification_passed and not self.refusal_certain
```

### RefusalGuard

```quire
self.begin_saved and self.selection_current and self.live and self.refusal_certain and not self.reply_bound
```

## Operations

### dispatch

Pre: DispatchGuard

Consume the sole invocation authority before calling the adapter. Keep the
core ticket for completion. Linux may sign only after its broker's fresh
match and TPM policy checks. Windows requests a single verified assertion.

### receive

Pre: ReplyGuard

Accept one candidate for common verification. No OS callback writes a session.

### complete

Pre: CompleteGuard

Finish through the core commit. Only a successful durable transition to
`verified` permits the response. Persistence failure requires reconciliation.

### refuse

Pre: RefusalGuard

Record the confirmed refusal through the common failure path.

### reject

Pre: RejectionGuard

When the common verifier definitively rejects the bound candidate, record
`signature_rejected`. Preserve the artifact for inspection. Its presence
blocks retry under the signing machine's `attempt_signature_absent` guard.

### abandon

Close before Begin with no effect. After Begin, record unknown interaction
when completion is uncertain. If persistence fails or the process dies,
the last durable checkpoint controls recovery. Never infer a safe retry.

## States

| State | Description |
|---|---|
| preparing | Waiting for core admission or cancellation |
| pending | One native invocation dispatched |
| checking | A bound result is available for verification |
| closed | No authority to call, complete or publish from this instance |

## Transitions

| From | To | Trigger | Guard | Emits |
|---|---|---|---|---|
| preparing | pending | dispatch | DispatchGuard | |
| pending | checking | receive | ReplyGuard | |
| checking | closed | complete | CompleteGuard | |
| pending | closed | refuse | RefusalGuard | |
| checking | closed | reject | RejectionGuard | |
| preparing | closed | abandon | | |
| pending | closed | abandon | | |
| checking | closed | abandon | | |

An unlisted or failed transition leaves state unchanged and produces no effect.
The coordinator discards unrelated replies, abandons on cancellation, timeout,
binding drift, indeterminate verification or lost contact, and drains owned resources on
every exit. A late signature can only be considered through explicit common
reconciliation. Retry belongs exclusively to the durable signing machine.

## Diagram

```mermaid
stateDiagram-v2
  [*] --> preparing
  preparing --> pending: dispatch
  pending --> checking: receive
  checking --> closed: complete
  pending --> closed: refuse
  checking --> closed: reject
  preparing --> closed: abandon
  pending --> closed: abandon
  checking --> closed: abandon
```
