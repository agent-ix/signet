---
id: signet_helper_operation_machine
title: SignetHelperOperation
type: state_machine
object: state_machine
relationships:
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
---
# SignetHelperOperation

The macOS qualification bridge admits one preparation-only operation at a time, identified by a generation. It has no signing state: `sign` is refused in every state.

Every path through these rows is listed in the [path matrix](../assurance/path-matrix.md).

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| request_valid | Boolean | 1..1 | |
| fingerprint_matches | Boolean | 1..1 | |
| generation_current | Boolean | 1..1 | |

## Invariants

### PrepareGuard

```quire
self.request_valid and self.fingerprint_matches
```

### GenerationGuard

```quire
self.generation_current
```

## Operations

### prepare

Pre: PrepareGuard

### cancel

Pre: GenerationGuard

### release

Pre: GenerationGuard

## States

| State | Description |
|---|---|
| vacant | No admitted operation; stale generations refuse |
| prepared | Five byte views are readable |
| cancelled | Views and signing refuse as cancelled |

## Transitions

| From | To | Trigger | Guard | Emits |
|---|---|---|---|---|
| vacant | prepared | prepare | PrepareGuard | |
| prepared | cancelled | cancel | GenerationGuard | |
| cancelled | cancelled | cancel | GenerationGuard | |
| prepared | vacant | release | GenerationGuard | |
| cancelled | vacant | release | GenerationGuard | |

## Diagram

```mermaid
stateDiagram-v2
  [*] --> vacant
  vacant --> prepared: prepare
  prepared --> cancelled: cancel
  prepared --> vacant: release
  cancelled --> vacant: release
```
