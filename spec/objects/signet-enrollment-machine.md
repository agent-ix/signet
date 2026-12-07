---
id: signet_enrollment_machine
title: SignetEnrollmentLifecycle
type: state_machine
object: state_machine
relationships:
  - {target: 'ix://agent-ix/signet/signet_session_contract', type: references}
  - {target: 'ix://agent-ix/signet/signet_key_capability_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_local_policy_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_enrollment', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keyrole', type: references}
---
# SignetEnrollmentLifecycle

Enrollment rows of the shared session transition table. A session exists only after every input of its plan is present and every refusal that needs no child process has been decided. The plan is the ordered key list of FR-015: role, mode, key type and class of each key, fixed at creation. Keys are enrolled one step per key in plan order, the companion first and the primary last. A generation step runs one child: `begin` precedes it. Importing an existing native identity runs no irreversible command: `identity_imported` records the identity, its public digest and `ready_to_publish` in one save; since a native primary always has a companion, it follows the companion's step. A public identity can be reconciled after interruption without pretending that child exit or a human action was observed. Key possession remains a separate later signature check. Before writing policy bytes, `begin_publish` persists exact destination and expected policy digest. A crash or partial publication remains `publishing`; reconciliation never writes; an explicit publish continuation creates only missing exact files. `published` is terminal; revalidating it returns an observation and writes nothing. The `begin_publish` check of a fresh policy directory is the authority: the earlier check before generation is a snapshot, and a directory filled in between refuses publication and leaves the generated keys in the session. `child_not_spawned` assigns a new `operation_id`. Enrollment has no retry: a hardware key may already exist, so a failed or interrupted generation at any step is reconciled or archived and a new enrollment is started, which generates every key again. The wait limit of NFR-001-AC-3 ends generation by the `interrupted` trigger with code `timeout`. Native import records an identity only when the public key's type is exactly `sk-ecdsa-sha2-nistp256@openssh.com`; its authenticator class stays declared. Every path through these rows is listed in the [path matrix](../assurance/path-matrix.md).

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| inputs_complete | Boolean | 1..1 | |
| plan_admitted | Boolean | 1..1 | |
| exact_tool_matches | Boolean | 1..1 | |
| signer_capability_available | Boolean | 1..1 | |
| prompt_route_admissible | Boolean | 1..1 | |
| key_artifacts_absent | Boolean | 1..1 | |
| earlier_steps_observed | Boolean | 1..1 | |
| first_step | Boolean | 1..1 | |
| last_step | Boolean | 1..1 | |
| spawn_failed | Boolean | 1..1 | |
| import_route | Boolean | 1..1 | |
| identity_valid | Boolean | 1..1 | |
| observed_key_type_matches | Boolean | 1..1 | |
| companion_protected | Boolean | 1..1 | |
| fresh_policy | Boolean | 1..1 | |
| policy_digest_matches | Boolean | 1..1 | |
| publication_intent_durable | Boolean | 1..1 | |
| exact_policy_matches | Boolean | 1..1 | |

## Field Rules

- `plan_admitted`: every key's type, mode, class and role admitted, and the never-sole rule holds
- `signer_capability_available`: for the current step's key
- `key_artifacts_absent`: for the current step
- `earlier_steps_observed`: every earlier step's identity is recorded and unchanged
- `import_route`: the current step imports a native identity
- `observed_key_type_matches`: the public key's type is the step's planned type
- `companion_protected`: true unless the step is a companion whose private key opens without a passphrase

## Invariants

### BeginGuard

```quire
not self.import_route and self.inputs_complete and self.plan_admitted and self.exact_tool_matches and self.signer_capability_available and self.prompt_route_admissible and self.key_artifacts_absent and self.earlier_steps_observed and self.fresh_policy
```

### ImportGuard

```quire
self.import_route and self.last_step and self.inputs_complete and self.plan_admitted and self.exact_tool_matches and self.signer_capability_available and self.earlier_steps_observed and self.identity_valid and self.observed_key_type_matches and self.fresh_policy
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

### StepIdentityGuard

```quire
self.identity_valid and self.observed_key_type_matches and self.companion_protected and not self.last_step
```

### IdentityGuard

```quire
self.identity_valid and self.observed_key_type_matches and self.companion_protected and self.last_step and self.earlier_steps_observed
```

### PublishGuard

```quire
self.identity_valid and self.earlier_steps_observed and self.fresh_policy
```

### PublishedGuard

```quire
self.identity_valid and self.policy_digest_matches and self.publication_intent_durable and self.exact_policy_matches
```

## Operations

### begin

Pre: BeginGuard

### identity_imported

Pre: ImportGuard

### child_not_spawned

Pre: NotSpawnedGuard

### child_success

### child_failure

### interrupted

### step_identity_observed

Pre: StepIdentityGuard

### identity_observed

Pre: IdentityGuard

### identity_absent

### begin_publish

Pre: PublishGuard

### publish_complete

Pre: PublishedGuard

### publish_incomplete

## States

| State | Description |
|---|---|
| not_started | No key-generation or import attempt |
| partially_enrolled | Every step before the current one has an exact identity recorded; the current step has not begun; nothing can be published |
| awaiting_human | Durable checkpoint precedes one generation attempt for the current step |
| observed_success | Child returned zero; the current step's public identity not yet reconciled |
| observed_failure | Child returned nonzero |
| unknown_interaction | Interrupted or attempted step without an exact identity |
| ready_to_publish | Every step's exact public identity validated; policy not published |
| publishing | Durable exact policy intent; files may be absent or complete |
| published | Every key's exact identity published into a local digest-bound policy |

## Transitions

| From | To | Trigger | Guard | Emits |
|---|---|---|---|---|
| not_started | awaiting_human | begin | BeginGuard | |
| partially_enrolled | awaiting_human | begin | BeginGuard | |
| partially_enrolled | ready_to_publish | identity_imported | ImportGuard | |
| awaiting_human | not_started | child_not_spawned | FirstNotSpawnedGuard | |
| awaiting_human | partially_enrolled | child_not_spawned | LaterNotSpawnedGuard | |
| awaiting_human | observed_success | child_success | | |
| awaiting_human | observed_failure | child_failure | | |
| awaiting_human | unknown_interaction | interrupted | | |
| awaiting_human | unknown_interaction | identity_absent | | |
| observed_success | unknown_interaction | identity_absent | | |
| observed_failure | observed_failure | identity_absent | | |
| unknown_interaction | unknown_interaction | identity_absent | | |
| awaiting_human | partially_enrolled | step_identity_observed | StepIdentityGuard | |
| observed_success | partially_enrolled | step_identity_observed | StepIdentityGuard | |
| observed_failure | partially_enrolled | step_identity_observed | StepIdentityGuard | |
| unknown_interaction | partially_enrolled | step_identity_observed | StepIdentityGuard | |
| awaiting_human | ready_to_publish | identity_observed | IdentityGuard | |
| observed_success | ready_to_publish | identity_observed | IdentityGuard | |
| observed_failure | ready_to_publish | identity_observed | IdentityGuard | |
| unknown_interaction | ready_to_publish | identity_observed | IdentityGuard | |
| ready_to_publish | publishing | begin_publish | PublishGuard | |
| publishing | publishing | publish_incomplete | | |
| publishing | published | publish_complete | PublishedGuard | |

## Steps

| Plan | Step 1 | Step 2 | Publication |
|---|---|---|---|
| single key | generate the primary | - | one allowed-signers line |
| dual, yubikey primary | generate the companion (software, passphrase) | generate the primary on the authenticator | two lines, companion first |
| dual, macos_native primary | generate the companion (software, passphrase) | import the native primary | two lines, companion first |

Interruption between two keys leaves one of these durable states, each with a way out:

| Interrupted at | Durable state | Offered next |
|---|---|---|
| after step 1 begin, before its child returns | awaiting_human, step 1 | reconcile, which records a late identity into partially_enrolled |
| step 1 identity recorded, step 2 not begun | partially_enrolled | generate or import step 2, or archive |
| after step 2 begin, before its child returns | awaiting_human, step 2 | reconcile |
| step 2 failed or interrupted | observed_failure or unknown_interaction, step 2 | reconcile, or archive and enroll again |
| a companion that opens without a passphrase | the step's stage, unchanged | archive and enroll again |

## Reconciliation

A reconciliation holds the session lock, so no live Signet process owns the attempt. On `awaiting_human` it therefore first saves `interrupted`, to `unknown_interaction`, and only then inspects the key. A refusal from the inspection, such as an unreadable, changed or symlinked key, another key type or a companion without a passphrase, leaves a stage that offers archive. On `not_started`, `partially_enrolled`, `ready_to_publish` and `published` reconciliation writes nothing.

## Attempts

`operation_id` names one attempt of the current step. `child_not_spawned`, `step_identity_observed` and `identity_observed` or `identity_imported` end a step; each of the first two assigns a new `operation_id` in the same save. Each step records its own operator action; a report addresses the current step's attempt when it has begun, else the last step with a recorded identity.

## Failure Classes

A generation child that exits nonzero yields one class from the signing machine's class table. A class informs the operator and selects no transition and no guard.

## Diagram

```mermaid
stateDiagram-v2
  [*] --> not_started
  not_started --> awaiting_human: begin [BeginGuard]
  partially_enrolled --> awaiting_human: begin [BeginGuard]
  partially_enrolled --> ready_to_publish: identity_imported [ImportGuard]
  awaiting_human --> not_started: child_not_spawned [first step]
  awaiting_human --> partially_enrolled: child_not_spawned [later step]
  awaiting_human --> observed_success: child_success
  awaiting_human --> observed_failure: child_failure
  awaiting_human --> unknown_interaction: interrupted
  awaiting_human --> unknown_interaction: identity_absent
  unknown_interaction --> unknown_interaction: identity_absent
  awaiting_human --> partially_enrolled: step_identity_observed
  observed_success --> partially_enrolled: step_identity_observed
  observed_failure --> partially_enrolled: step_identity_observed
  unknown_interaction --> partially_enrolled: step_identity_observed
  awaiting_human --> ready_to_publish: identity_observed
  observed_success --> ready_to_publish: identity_observed
  observed_failure --> ready_to_publish: identity_observed
  unknown_interaction --> ready_to_publish: identity_observed
  observed_success --> unknown_interaction: identity_absent
  observed_failure --> observed_failure: identity_absent
  ready_to_publish --> publishing: begin_publish [PublishGuard]
  publishing --> publishing: publish_incomplete
  publishing --> published: publish_complete [PublishedGuard]
  published --> [*]
```
