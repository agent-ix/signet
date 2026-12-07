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
---
# SignetEnrollmentLifecycle

Enrollment rows of the shared session transition table. A session exists only after every input of its route is present and every refusal that needs no child process has been decided. Generation runs one child: `begin` precedes it. Importing an existing identity runs no irreversible command: `identity_imported` records the identity, its public digest and `ready_to_publish` in one save. A public identity can be reconciled after interruption without pretending that child exit or a human action was observed. Key possession remains a separate later signature check. Before writing policy bytes, `begin_publish` persists exact destination and expected policy digest. A crash or partial publication remains `publishing`; reconciliation never writes; an explicit publish continuation creates only missing exact files. `published` is terminal; revalidating it returns an observation and writes nothing. The `begin_publish` check of a fresh policy directory is the authority: the earlier check before generation is a snapshot, and a directory filled in between refuses publication and leaves the generated key in the session. `child_not_spawned` assigns a new `operation_id`. Enrollment has no retry: a hardware key may already exist, so a failed or interrupted generation is reconciled or archived and a new enrollment is started. The wait limit of NFR-001-AC-3 ends generation by the `interrupted` trigger with code `timeout`. Native import records an identity only when the public key's type is exactly `sk-ecdsa-sha2-nistp256@openssh.com`; its authenticator class stays declared. Every path through these rows is listed in the [path matrix](../assurance/path-matrix.md).

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| inputs_complete | Boolean | 1..1 | |
| exact_tool_matches | Boolean | 1..1 | |
| signer_capability_available | Boolean | 1..1 | |
| prompt_route_admissible | Boolean | 1..1 | |
| key_artifacts_absent | Boolean | 1..1 | |
| spawn_failed | Boolean | 1..1 | |
| import_route | Boolean | 1..1 | |
| identity_valid | Boolean | 1..1 | |
| fresh_policy | Boolean | 1..1 | |
| policy_digest_matches | Boolean | 1..1 | |
| publication_intent_durable | Boolean | 1..1 | |
| exact_policy_matches | Boolean | 1..1 | |

## Invariants

### BeginGuard

```quire
not self.import_route and self.inputs_complete and self.exact_tool_matches and self.signer_capability_available and self.prompt_route_admissible and self.key_artifacts_absent and self.fresh_policy
```

### ImportGuard

```quire
self.import_route and self.inputs_complete and self.exact_tool_matches and self.signer_capability_available and self.identity_valid and self.fresh_policy
```

### NotSpawnedGuard

```quire
self.spawn_failed
```

### IdentityGuard

```quire
self.identity_valid
```

### PublishGuard

```quire
self.identity_valid and self.fresh_policy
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
| awaiting_human | Durable checkpoint precedes one generation attempt |
| observed_success | Child returned zero; public identity not yet reconciled |
| observed_failure | Child returned nonzero |
| unknown_interaction | Interrupted or attempted enrollment without an exact identity |
| ready_to_publish | Exact public identity validated; policy not published |
| publishing | Durable exact policy intent; files may be absent or complete |
| published | Exact identity published into a local digest-bound policy |

## Transitions

| From | To | Trigger | Guard | Emits |
|---|---|---|---|---|
| not_started | awaiting_human | begin | BeginGuard | |
| not_started | ready_to_publish | identity_imported | ImportGuard | |
| awaiting_human | not_started | child_not_spawned | NotSpawnedGuard | |
| awaiting_human | observed_success | child_success | | |
| awaiting_human | observed_failure | child_failure | | |
| awaiting_human | unknown_interaction | interrupted | | |
| awaiting_human | unknown_interaction | identity_absent | | |
| observed_success | unknown_interaction | identity_absent | | |
| observed_failure | unknown_interaction | identity_absent | | |
| unknown_interaction | unknown_interaction | identity_absent | | |
| awaiting_human | ready_to_publish | identity_observed | IdentityGuard | |
| observed_success | ready_to_publish | identity_observed | IdentityGuard | |
| observed_failure | ready_to_publish | identity_observed | IdentityGuard | |
| unknown_interaction | ready_to_publish | identity_observed | IdentityGuard | |
| ready_to_publish | publishing | begin_publish | PublishGuard | |
| publishing | publishing | publish_incomplete | | |
| publishing | published | publish_complete | PublishedGuard | |

## Diagram

```mermaid
stateDiagram-v2
  [*] --> not_started
  not_started --> awaiting_human: begin [BeginGuard]
  not_started --> ready_to_publish: identity_imported [ImportGuard]
  awaiting_human --> not_started: child_not_spawned
  awaiting_human --> observed_success: child_success
  awaiting_human --> observed_failure: child_failure
  awaiting_human --> unknown_interaction: interrupted
  awaiting_human --> unknown_interaction: identity_absent
  unknown_interaction --> unknown_interaction: identity_absent
  awaiting_human --> ready_to_publish: identity_observed
  observed_success --> ready_to_publish: identity_observed
  observed_failure --> ready_to_publish: identity_observed
  unknown_interaction --> ready_to_publish: identity_observed
  observed_success --> unknown_interaction: identity_absent
  observed_failure --> unknown_interaction: identity_absent
  ready_to_publish --> publishing: begin_publish [PublishGuard]
  publishing --> publishing: publish_incomplete
  publishing --> published: publish_complete [PublishedGuard]
  published --> [*]
```
