---
id: signet_outbox_machine
title: SignetOutboxRequest
type: state_machine
object: state_machine
relationships:
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_approvalexchange', type: references}
---
# SignetOutboxRequest

One request of `signet approval request`, in one private file under `<home>/outbox`. Every change is one atomic write under the outbox lock. The exchange process stores an answer; only a waiting process takes the other steps.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| answer_matches | Boolean | 1..1 | |
| answer_judged_invalid | Boolean | 1..1 | |
| answer_accepted | Boolean | 1..1 | |
| nonce_consumed_before | Boolean | 1..1 | |
| window_open | Boolean | 1..1 | |
| deadline_passed | Boolean | 1..1 | |

## Invariants

### StoreGuard

```quire
self.answer_matches and self.window_open
```

### RefuseGuard

```quire
self.answer_judged_invalid and self.window_open
```

### AcceptGuard

```quire
self.answer_accepted
```

### ConsumedGuard

```quire
self.nonce_consumed_before
```

### ExpireGuard

```quire
self.deadline_passed
```

## Operations

### store

Pre: StoreGuard

### refuse

Pre: RefuseGuard

### accept

Pre: AcceptGuard

### find_consumed

Pre: ConsumedGuard

### expire

Pre: ExpireGuard

### withdraw

## States

| State | Description |
|---|---|
| waiting | Listed to the link; holds no answer |
| answered | Holds one answer equal to the request or its denial, not yet verified |
| approved | A verified approval was returned once |
| denied | A verified denial was returned once |
| consumed | The nonce was consumed before a result was saved; no result is returned |
| expired | The window closed without a verified answer |
| withdrawn | The requester stopped waiting |

## Transitions

| From | To | Trigger | Guard | Emits |
|---|---|---|---|---|
| waiting | answered | store | StoreGuard | |
| answered | waiting | refuse | RefuseGuard | |
| answered | approved | accept | AcceptGuard | |
| answered | denied | accept | AcceptGuard | |
| answered | consumed | find_consumed | ConsumedGuard | |
| waiting | expired | expire | ExpireGuard | |
| answered | expired | expire | ExpireGuard | |
| waiting | withdrawn | withdraw | | |
| answered | withdrawn | withdraw | | |

## Diagram

```mermaid
stateDiagram-v2
  [*] --> waiting
  waiting --> answered: store
  answered --> waiting: refuse
  answered --> approved: accept
  answered --> denied: accept
  answered --> consumed: find_consumed
  waiting --> expired: expire
  answered --> expired: expire
  waiting --> withdrawn: withdraw
  answered --> withdrawn: withdraw
```
