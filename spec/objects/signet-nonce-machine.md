---
id: signet_nonce_machine
title: SignetReplayNonce
type: state_machine
object: state_machine
relationships:
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
---
# SignetReplayNonce

One key of namespace, audience, principal and nonce in a receiver's replay store. A CLI approval and its denial have the same key. The entry and the receiver-clock high-water persist in one atomic write. The store holds at most 8192 live entries and never evicts a live one. A high-water set by a wrong future clock refuses every later acceptance until the clock passes it; the only reset is manual.

Every path through these rows is listed in the [path matrix](../assurance/path-matrix.md).

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| clock_at_or_after_high_water | Boolean | 1..1 | |
| capacity_available | Boolean | 1..1 | |
| expired | Boolean | 1..1 | |

## Invariants

### ConsumeGuard

```quire
self.clock_at_or_after_high_water and self.capacity_available and not self.expired
```

### PruneGuard

```quire
self.clock_at_or_after_high_water and self.expired
```

## Operations

### consume

Pre: ConsumeGuard

### prune

Pre: PruneGuard

## States

| State | Description |
|---|---|
| unseen | No entry for the key |
| consumed | Entry held until its expiry; another acceptance refuses as replay |
| pruned | Entry removed after expiry; the expired statement is refused by its window and by the high-water |

## Transitions

| From | To | Trigger | Guard | Emits |
|---|---|---|---|---|
| unseen | consumed | consume | ConsumeGuard | |
| consumed | pruned | prune | PruneGuard | |

## Diagram

```mermaid
stateDiagram-v2
  [*] --> unseen
  unseen --> consumed: consume
  consumed --> pruned: prune
```
