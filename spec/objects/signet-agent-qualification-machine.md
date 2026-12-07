---
id: signet_agent_qualification_machine
title: SignetAgentQualification
type: state_machine
object: state_machine
relationships:
  - {target: 'ix://agent-ix/signet/signet_signing_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
---
# SignetAgentQualification

One invocation of the software agent qualification route. It drives the [signing machine](signet-signing-machine.md) through the shared preflight and a one-shot work ticket; it owns no session guard of its own.

Every path through these rows is listed in the [path matrix](../assurance/path-matrix.md).

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| common_preflight_passes | Boolean | 1..1 | |
| frame_exactly_approved | Boolean | 1..1 | |
| not_cancelled | Boolean | 1..1 | |
| inside_deadline | Boolean | 1..1 | |
| begin_saved | Boolean | 1..1 | |

## Invariants

### ListenGuard

```quire
self.common_preflight_passes and self.not_cancelled and self.inside_deadline
```

### RequestGuard

```quire
self.frame_exactly_approved and self.not_cancelled and self.inside_deadline
```

### GrantGuard

```quire
self.begin_saved and self.not_cancelled and self.inside_deadline
```

## Operations

### listen

Pre: ListenGuard

### request_signature

Pre: RequestGuard

### grant

Pre: GrantGuard

### reply

### teardown

## States

| State | Description |
|---|---|
| preparing | Shared preflight and exact approved frames |
| listening | Private endpoint and one child |
| awaiting_grant | One exact sign request received; no Begin yet |
| granted | Begin is durable; one signing callback may run |
| completing | Signature returned; child exit and verification observed |
| closed | Endpoint closed, child and tasks joined |

## Transitions

| From | To | Trigger | Guard | Emits |
|---|---|---|---|---|
| preparing | listening | listen | ListenGuard | |
| listening | awaiting_grant | request_signature | RequestGuard | |
| awaiting_grant | granted | grant | GrantGuard | |
| granted | completing | reply | | |
| preparing | closed | teardown | | |
| listening | closed | teardown | | |
| awaiting_grant | closed | teardown | | |
| granted | closed | teardown | | |
| completing | closed | teardown | | |

## Diagram

```mermaid
stateDiagram-v2
  [*] --> preparing
  preparing --> listening: listen
  listening --> awaiting_grant: request_signature
  awaiting_grant --> granted: grant
  granted --> completing: reply
  completing --> closed: teardown
  preparing --> closed: teardown
  listening --> closed: teardown
  awaiting_grant --> closed: teardown
  granted --> closed: teardown
```
