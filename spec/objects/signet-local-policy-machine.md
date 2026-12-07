---
id: signet_local_policy_machine
title: SignetLocalPolicy
type: state_machine
object: state_machine
---
# SignetLocalPolicy

One policy directory holds at most one enrolled identity: `allowed-signers` and the digest-bound `enrollment.json`. The state is read from the two files, never from a session. Each file appears whole or not at all. Signet has no rotate, revoke or delete operation: a new identity needs a fresh directory, and a `damaged` directory is reset by hand.

Every path through these rows is listed in the [path matrix](../assurance/path-matrix.md).

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| directory_private | Boolean | 1..1 | |
| intent_durable | Boolean | 1..1 | |
| file_matches_intent | Boolean | 1..1 | |
| pair_digest_bound | Boolean | 1..1 | |

## Invariants

### WriteGuard

```quire
self.directory_private and self.intent_durable
```

### BindGuard

```quire
self.directory_private and self.pair_digest_bound
```

## Operations

### write_first_file

Pre: WriteGuard

### write_second_file

Pre: BindGuard

### observe_damage

## States

| State | Description |
|---|---|
| absent | Neither file exists; the directory is fresh |
| incomplete | Exactly the intended allowed-signers file exists; only the owning publication may finish it |
| configured | Both files exist and are digest-bound; the only state that authorizes signing or verification |
| damaged | Mismatched, malformed, symlinked or non-private content; every authorizing operation refuses |

## Transitions

| From | To | Trigger | Guard | Emits |
|---|---|---|---|---|
| absent | incomplete | write_first_file | WriteGuard | |
| incomplete | configured | write_second_file | BindGuard | |
| absent | damaged | observe_damage | | |
| incomplete | damaged | observe_damage | | |
| configured | damaged | observe_damage | | |

## Diagram

```mermaid
stateDiagram-v2
  [*] --> absent
  absent --> incomplete: write_first_file
  incomplete --> configured: write_second_file
  configured --> damaged: observe_damage
  incomplete --> damaged: observe_damage
```
