---
id: signet_signing_machine
title: SignetSigningLifecycle
type: state_machine
object: state_machine
relationships:
  - {target: 'ix://agent-ix/signet/signet_session_contract', type: references}
  - {target: 'ix://agent-ix/signet/signet_key_capability_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keyrole', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_response', type: references}
---
# SignetSigningLifecycle

One typed transition table in `session` owns both operation-kind lifecycles. This view describes its Sign rows. The core is the only caller of the table: the CLI and the terminal view are drivers and hold no guard. A signing session signs one step per key of the statement's `signers`, in that order: the companion, when present, first and the primary last. Every step signs the same RFC8785 bytes of the Request. Every refusal that can be decided without a child process is decided before `begin`, so a refused step stays where it was and can be attempted again. `begin` takes a prepared child, which carries the signer capability of the [key capability machine](signet-key-capability-machine.md) for the current step's key. A prepared child is a snapshot, not a lease: every guard fact is read again, under the session lock, in the commit that uses it. Command exit, failure class and operator action are recorded fields, not transition inputs. `child_not_spawned` is admitted only to the invocation that holds the operating system's spawn failure; reconciliation never emits it. `verified` is terminal: later reverification returns an observation and writes nothing. Every path through these rows is listed in the [path matrix](../assurance/path-matrix.md).

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| exact_request_matches | Boolean | 1..1 | |
| request_signers_match_enrollment | Boolean | 1..1 | |
| request_claim_owned | Boolean | 1..1 | |
| request_window_open | Boolean | 1..1 | |
| own_child_returned | Boolean | 1..1 | |
| exact_identity_matches | Boolean | 1..1 | |
| exact_tool_matches | Boolean | 1..1 | |
| signer_capability_available | Boolean | 1..1 | |
| prompt_route_admissible | Boolean | 1..1 | |
| earlier_steps_verified | Boolean | 1..1 | |
| attempt_signature_absent | Boolean | 1..1 | |
| first_step | Boolean | 1..1 | |
| last_step | Boolean | 1..1 | |
| spawn_failed | Boolean | 1..1 | |
| signature_valid | Boolean | 1..1 | |
| principal_trusted | Boolean | 1..1 | |
| observed_key_type_matches | Boolean | 1..1 | |
| render_binding_matches | Boolean | 1..1 | |
| required_flags_present | Boolean | 1..1 | |
| operator_requested | Boolean | 1..1 | |

## Field Rules

- `signer_capability_available`: for the current step's key
- `earlier_steps_verified`: every earlier step's signature digest is saved and its file unchanged
- `principal_trusted`: observed fingerprint is the current step's enrolled key
- `required_flags_present`: the primary's mode flags; always true for the companion
- `own_child_returned`: this invocation ran the attempt's child itself, with a wait that ends no later than the request window, and holds its result; false for every reconciliation and every work-ticket completion, whose child Signet did not run
- `prompt_route_admissible`: for the local route, standard input, output and error are terminals, the controlling terminal `/dev/tty` opens and the wait limit is not zero

## Invariants

### BeginGuard

```quire
self.exact_request_matches and self.request_signers_match_enrollment and self.request_claim_owned and self.request_window_open and self.exact_identity_matches and self.exact_tool_matches and self.signer_capability_available and self.prompt_route_admissible and self.earlier_steps_verified and self.attempt_signature_absent
```

### NotSpawnedGuard

```quire
self.spawn_failed
```

### FirstNotSpawnedGuard

```quire
self.spawn_failed and self.first_step
```

### LaterNotSpawnedGuard

```quire
self.spawn_failed and not self.first_step
```

### StepVerifiedGuard

```quire
self.exact_request_matches and self.exact_identity_matches and self.render_binding_matches and self.signature_valid and self.principal_trusted and self.observed_key_type_matches and self.required_flags_present and not self.last_step
```

### VerificationGuard

```quire
self.exact_request_matches and self.exact_identity_matches and self.render_binding_matches and self.signature_valid and self.principal_trusted and self.observed_key_type_matches and self.required_flags_present and self.last_step and self.earlier_steps_verified and (self.own_child_returned or self.request_window_open)
```

### RetryGuard

```quire
self.operator_requested and self.request_window_open and self.request_claim_owned and self.attempt_signature_absent
```

### FirstRetryGuard

```quire
self.operator_requested and self.request_window_open and self.request_claim_owned and self.attempt_signature_absent and self.first_step
```

### LaterRetryGuard

```quire
self.operator_requested and self.request_window_open and self.request_claim_owned and self.attempt_signature_absent and not self.first_step and self.earlier_steps_verified
```

## Operations

### begin

Pre: BeginGuard

### child_not_spawned

Pre: NotSpawnedGuard

### child_success

### child_failure

### interrupted

### step_verified

Pre: StepVerifiedGuard

### signature_verified

Pre: VerificationGuard

### signature_rejected

### signature_absent

### retry

Pre: RetryGuard

## States

| State | Description |
|---|---|
| not_started | No step has a recorded attempt or signature; explicit signing of the first step remains possible |
| partially_signed | Every step before the current one has a verified signature saved; the current step has no attempt; continuing signs the current step; no Response can be written |
| awaiting_human | Durable checkpoint precedes exactly one child attempt for the current step |
| observed_success | Child exit zero, the current step's signature not yet verified |
| observed_failure | Child nonzero, or the verifier refused the current step's signature |
| unknown_interaction | Interrupted, timed out or attempted step without a signature |
| verified | Every step's signature, identity, observed key type and required flags verified; terminal; no human action inferred beyond those flags |

## Transitions

| From | To | Trigger | Guard | Emits |
|---|---|---|---|---|
| not_started | awaiting_human | begin | BeginGuard | |
| partially_signed | awaiting_human | begin | BeginGuard | |
| awaiting_human | not_started | child_not_spawned | FirstNotSpawnedGuard | |
| awaiting_human | partially_signed | child_not_spawned | LaterNotSpawnedGuard | |
| awaiting_human | observed_success | child_success | | |
| awaiting_human | observed_failure | child_failure | | |
| awaiting_human | unknown_interaction | interrupted | | |
| awaiting_human | unknown_interaction | signature_absent | | |
| observed_success | unknown_interaction | signature_absent | | |
| observed_failure | observed_failure | signature_absent | | |
| unknown_interaction | unknown_interaction | signature_absent | | |
| awaiting_human | partially_signed | step_verified | StepVerifiedGuard | |
| observed_success | partially_signed | step_verified | StepVerifiedGuard | |
| observed_failure | partially_signed | step_verified | StepVerifiedGuard | |
| unknown_interaction | partially_signed | step_verified | StepVerifiedGuard | |
| awaiting_human | verified | signature_verified | VerificationGuard | |
| observed_success | verified | signature_verified | VerificationGuard | |
| observed_failure | verified | signature_verified | VerificationGuard | |
| unknown_interaction | verified | signature_verified | VerificationGuard | |
| awaiting_human | observed_failure | signature_rejected | | |
| observed_success | observed_failure | signature_rejected | | |
| observed_failure | observed_failure | signature_rejected | | |
| unknown_interaction | observed_failure | signature_rejected | | |
| observed_failure | not_started | retry | FirstRetryGuard | |
| unknown_interaction | not_started | retry | FirstRetryGuard | |
| observed_failure | partially_signed | retry | LaterRetryGuard | |
| unknown_interaction | partially_signed | retry | LaterRetryGuard | |

## Steps

The session record holds the step list fixed at import: for each signer of the statement, its role, key type, fingerprint and, once verified, the operation id of the attempt that produced its signature and that signature's digest. The current step is the first step with no verified signature. A step is verified only by its own attempt's signature; a verified step's signature is never replaced, re-signed or removed by a later step, a retry or a reconciliation. A Response, evidence export or any other output carrying signatures is produced only in `verified`, holding every step's signature in signer order.

| Ordered step | Key | Before it begins | After its signature verifies |
|---|---|---|---|
| 1 | first signer: the companion in dual mode, else the primary | request imported, claim owned | `partially_signed` if a primary step follows, else `verified` |
| 2 | the primary, in dual mode only | step 1 verified and saved | `verified` |

Interruption between two signatures leaves one of these durable states, each with a way out:

| Interrupted at | Durable state | Offered next |
|---|---|---|
| after step 1 begin, before its child returns | awaiting_human, step 1 | reconcile, which verifies a late signature into partially_signed |
| after step 1's child, before its verification is saved | observed_success, step 1 | reconcile |
| after step 1 verified, before step 2 begins | partially_signed | sign (step 2) while the window is open, else archive |
| after step 2 begin, before its child returns | awaiting_human, step 2 | reconcile |
| step 2 failed with no signature | observed_failure or unknown_interaction, step 2 | retry into partially_signed while the window is open, or archive |
| step 2 signature refused | observed_failure, step 2 | archive; a new request |

## Reconciliation

A reconciliation holds the session lock, so no live Signet process owns the attempt. On `awaiting_human` it therefore first saves `interrupted`, to `unknown_interaction`, and only then inspects the artifacts. A refusal from the inspection, such as a changed policy, a removed earlier signature or an unreadable signature, leaves `unknown_interaction`, which offers archive; a good late signature still reaches `partially_signed` or `verified` in the same call. On `not_started`, `partially_signed` and `verified` reconciliation writes nothing.

A reconciliation after the request window has closed never records `verified`: a signature found then may have been made after expiry. The signature file is kept, no Response is written, the refusal is `policy/request` and the way out is archive and a new request. A session already `verified` stays so when its window closes; the receiver's own window check still applies.

## Attempts

`operation_id` names one attempt of the current step. It is fixed from `begin` until that step ends. `child_not_spawned`, `retry` and `step_verified` each assign a new `operation_id` in the same save, so a ticket or completion bound to the earlier id is refused and the next attempt has its own paths. `session_id` and the request claim do not change.

Each step records its own operator action. A report addresses the current step's attempt when it has begun, else the last verified step; a retry and a later step start with `unknown`.

A retry is a human action: one explicit command or menu choice, never a loop, a timer, a resume or a reconciliation. It is admitted only while the request window is open and the current attempt has no signature. It repeats the current step only; earlier verified steps keep their signatures. A signature that was produced and refused, including for a missing presence flag or a key type that differs from the enrolled one, ends the request: it can only be archived. The receiver consumes a request's nonce once, so a second attempt cannot produce a second acceptance.

Each attempt signs its own copy of the request and writes its signature beside it, under its `operation_id`. After a process death the earlier OpenSSH prompt may still be open; the operator is told so before the retry. Whatever that child writes lands under the earlier id, which is never read again and never meets the new attempt's files.

The wait limit of NFR-001-AC-3 ends an attempt by the `interrupted` trigger with code `timeout`. The window is checked at every `begin`, so an expired request never signs a further step.

## Failure Classes

A signing or key-generation child that exits nonzero yields one class. Each stderr line is compared, after removing its line ending including a carriage return, as a whole line with the class lines below, under Signet's own arguments, environment and verbosity. Output holding exactly one distinct class line has that class, and its other lines are ignored. No class line, or two different ones, is `unknown_failure`. A class informs the operator and selects no transition and no guard.

| Class | Whole line | Layer |
|---|---|---|
| provider_missing | `No FIDO SecurityKeyProvider specified` | provider |
| provider_unsupported | `internal security key support not enabled` | provider |
| device_not_found | `Couldn't sign message: device not found` | device |
| device_not_found | `Key enrollment failed: device not found`, from key generation | device |
| pin_or_action_refused | `Couldn't sign message: incorrect passphrase supplied to decrypt private key` | device |
| pin_or_action_refused | a line beginning `Load key "` and ending `": incorrect passphrase supplied to decrypt private key` | identity |
| unsupported_feature | `Couldn't sign message: requested feature not supported` | device |
| unknown_failure | no class line, for example `Couldn't sign message: invalid format` alone | tool |

- `pin_or_action_refused` covers a wrong PIN and a refused user action: OpenSSH reports both with that one line. The operator is told the authenticator refused, not that the PIN was wrong, and that a wrong PIN spends one of its retries.
- A wrong passphrase of a key file, the companion's included, is the `Load key` line: its layer is the key file, reported as identity. Only its fixed beginning and end are compared, because OpenSSH escapes bytes of the quoted path.
- `device_not_found` covers no authenticator and, for a touch-only key, another authenticator.
- Removing the device while it signs, a touch that times out on the device and a blocked PIN are all reported as `invalid format`, which is `unknown_failure` and cannot be told apart.
- `provider_missing` is followed by an `invalid format` line, which is not a class line.

## Diagram

```mermaid
stateDiagram-v2
  [*] --> not_started
  not_started --> awaiting_human: begin [BeginGuard]
  partially_signed --> awaiting_human: begin [BeginGuard]
  awaiting_human --> not_started: child_not_spawned [first step]
  awaiting_human --> partially_signed: child_not_spawned [later step]
  awaiting_human --> observed_success: child_success
  awaiting_human --> observed_failure: child_failure
  awaiting_human --> unknown_interaction: interrupted
  awaiting_human --> unknown_interaction: signature_absent
  awaiting_human --> observed_failure: signature_rejected
  awaiting_human --> partially_signed: step_verified
  observed_success --> partially_signed: step_verified
  observed_failure --> partially_signed: step_verified
  unknown_interaction --> partially_signed: step_verified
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
  observed_failure --> not_started: retry [first step]
  unknown_interaction --> not_started: retry [first step]
  observed_failure --> partially_signed: retry [later step]
  unknown_interaction --> partially_signed: retry [later step]
  verified --> [*]
```
