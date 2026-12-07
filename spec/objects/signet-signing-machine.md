---
id: signet_signing_machine
title: SignetSigningLifecycle
type: state_machine
object: state_machine
relationships:
  - {target: 'ix://agent-ix/signet/signet_session_contract', type: references}
  - {target: 'ix://agent-ix/signet/signet_key_capability_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
---
# SignetSigningLifecycle

One typed transition table in `session` owns both operation-kind lifecycles. This view describes its Sign rows. The core is the only caller of the table: the CLI and the terminal view are drivers and hold no guard. Every refusal that can be decided without a child process is decided before `begin`, so a refused request stays `not_started` and can be attempted again. `begin` takes a prepared child, which carries the signer capability of the [key capability machine](signet-key-capability-machine.md). A prepared child is a snapshot, not a lease: every guard fact is read again, under the session lock, in the commit that uses it. Command exit, failure class and operator action are recorded fields, not transition inputs. `child_not_spawned` is admitted only to the invocation that holds the operating system's spawn failure; reconciliation never emits it. `verified` is terminal: later reverification returns an observation and writes nothing. Every path through these rows is listed in the [path matrix](../assurance/path-matrix.md).

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| exact_request_matches | Boolean | 1..1 | |
| request_claim_owned | Boolean | 1..1 | |
| request_window_open | Boolean | 1..1 | |
| exact_identity_matches | Boolean | 1..1 | |
| exact_tool_matches | Boolean | 1..1 | |
| signer_capability_available | Boolean | 1..1 | |
| prompt_route_admissible | Boolean | 1..1 | |
| attempt_signature_absent | Boolean | 1..1 | |
| spawn_failed | Boolean | 1..1 | |
| signature_valid | Boolean | 1..1 | |
| principal_trusted | Boolean | 1..1 | |
| render_binding_matches | Boolean | 1..1 | |
| required_flags_present | Boolean | 1..1 | |
| operator_requested | Boolean | 1..1 | |

## Invariants

### BeginGuard

```quire
self.exact_request_matches and self.request_claim_owned and self.request_window_open and self.exact_identity_matches and self.exact_tool_matches and self.signer_capability_available and self.prompt_route_admissible and self.attempt_signature_absent
```

### NotSpawnedGuard

```quire
self.spawn_failed
```

### VerificationGuard

```quire
self.exact_request_matches and self.exact_identity_matches and self.render_binding_matches and self.signature_valid and self.principal_trusted and self.required_flags_present
```

### RetryGuard

```quire
self.operator_requested and self.request_window_open and self.request_claim_owned and self.attempt_signature_absent
```

## Operations

### begin

Pre: BeginGuard

### child_not_spawned

Pre: NotSpawnedGuard

### child_success

### child_failure

### interrupted

### signature_verified

Pre: VerificationGuard

### signature_rejected

### signature_absent

### retry

Pre: RetryGuard

## States

| State | Description |
|---|---|
| not_started | No child is running or recorded for the current operation id; explicit signing remains possible |
| awaiting_human | Durable checkpoint precedes exactly one child attempt |
| observed_success | Child exit zero, artifacts not yet verified |
| observed_failure | Child nonzero, or the verifier refused the observed signature |
| unknown_interaction | Interrupted, timed out or attempted operation without a signature |
| verified | Signature, local identity and the enrolled mode's required flags verified; terminal; no human action inferred beyond those flags |

## Transitions

| From | To | Trigger | Guard | Emits |
|---|---|---|---|---|
| not_started | awaiting_human | begin | BeginGuard | |
| awaiting_human | not_started | child_not_spawned | NotSpawnedGuard | |
| awaiting_human | observed_success | child_success | | |
| awaiting_human | observed_failure | child_failure | | |
| awaiting_human | unknown_interaction | interrupted | | |
| awaiting_human | unknown_interaction | signature_absent | | |
| observed_success | unknown_interaction | signature_absent | | |
| observed_failure | observed_failure | signature_absent | | |
| unknown_interaction | unknown_interaction | signature_absent | | |
| awaiting_human | verified | signature_verified | VerificationGuard | |
| observed_success | verified | signature_verified | VerificationGuard | |
| observed_failure | verified | signature_verified | VerificationGuard | |
| unknown_interaction | verified | signature_verified | VerificationGuard | |
| awaiting_human | observed_failure | signature_rejected | | |
| observed_success | observed_failure | signature_rejected | | |
| observed_failure | observed_failure | signature_rejected | | |
| unknown_interaction | observed_failure | signature_rejected | | |
| observed_failure | not_started | retry | RetryGuard | |
| unknown_interaction | not_started | retry | RetryGuard | |

## Attempts

`operation_id` names one attempt. It is fixed from `begin` until the session returns to `not_started`. Both returns, `child_not_spawned` and `retry`, assign a new `operation_id` in the same save, so a ticket or completion bound to the earlier id is refused. `session_id` and the request claim do not change.

A retry is a human action: one explicit command or menu choice, never a loop, a timer, a resume or a reconciliation. It is admitted only while the request window is open and the current attempt has no signature. A signature that was produced and refused, including for a missing presence flag, ends the request: it can only be archived. The receiver consumes a request's nonce once, so a second attempt cannot produce a second acceptance.

Each attempt signs its own copy of the request and writes its signature beside it, under its `operation_id`. After a process death the earlier OpenSSH prompt may still be open; the operator is told so before the retry. Whatever that child writes lands under the earlier id, which is never read again and never meets the new attempt's files.

The wait limit of NFR-001-AC-3 ends an attempt by the `interrupted` trigger with code `timeout`.

## Failure Classes

A signing child that exits nonzero yields one class. Each stderr line is compared, after removing its line ending including a carriage return, as a whole line with the class lines below, under Signet's own arguments, environment and verbosity. Output holding exactly one distinct class line has that class, and its other lines are ignored. No class line, or two different ones, is `unknown_failure`. A class informs the operator and selects no transition and no guard.

| Class | Whole line | Layer |
|---|---|---|
| provider_missing | `No FIDO SecurityKeyProvider specified` | provider |
| provider_unsupported | `internal security key support not enabled` | provider |
| device_not_found | `Couldn't sign message: device not found` | device |
| pin_or_action_refused | `Couldn't sign message: incorrect passphrase supplied to decrypt private key` | device |
| unsupported_feature | `Couldn't sign message: requested feature not supported` | device |
| unknown_failure | no class line, for example `Couldn't sign message: invalid format` alone | tool |

- `pin_or_action_refused` covers a wrong PIN and a refused user action: OpenSSH reports both with that one line. The operator is told the authenticator refused, not that the PIN was wrong, and that a wrong PIN spends one of its retries.
- `device_not_found` covers no authenticator and, for a touch-only key, another authenticator.
- Removing the device while it signs, a touch that times out on the device and a blocked PIN are all reported as `invalid format`, which is `unknown_failure` and cannot be told apart.
- `provider_missing` is followed by an `invalid format` line, which is not a class line.

## Diagram

```mermaid
stateDiagram-v2
  [*] --> not_started
  not_started --> awaiting_human: begin [BeginGuard]
  awaiting_human --> not_started: child_not_spawned
  awaiting_human --> observed_success: child_success
  awaiting_human --> observed_failure: child_failure
  awaiting_human --> unknown_interaction: interrupted
  awaiting_human --> unknown_interaction: signature_absent
  awaiting_human --> observed_failure: signature_rejected
  awaiting_human --> verified: signature_verified
  observed_success --> verified: signature_verified
  observed_failure --> verified: signature_verified
  unknown_interaction --> verified: signature_verified
  observed_success --> unknown_interaction: signature_absent
  observed_success --> observed_failure: signature_rejected
  observed_failure --> observed_failure: signature_absent
  observed_failure --> observed_failure: signature_rejected
  unknown_interaction --> unknown_interaction: signature_absent
  unknown_interaction --> observed_failure: signature_rejected
  observed_failure --> not_started: retry [RetryGuard]
  unknown_interaction --> not_started: retry [RetryGuard]
  verified --> [*]
```
