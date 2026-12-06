---
id: signet_enrollment_machine
title: SignetEnrollmentLifecycle
type: state_machine
object: state_machine
---
# SignetEnrollmentLifecycle

Enrollment rows of the shared session transition table. A public identity can be reconciled after interruption without pretending that child exit or a human action was observed. Key possession remains a separate later signature check. `published` is terminal with respect to enrollment creation/publication; resume can only revalidate the same identity. Before writing policy bytes, `begin_publish` persists exact destination and expected identity/policy digest. A crash or partial write remains `publishing`; resume inspects without writes. Explicit `publish` continuation creates only missing exact files at that destination, never overwrites a mismatched file or selects a different policy.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| exact_tool_matches | Boolean | 1..1 | |
| identity_valid | Boolean | 1..1 | |
| fresh_policy | Boolean | 1..1 | |
| policy_digest_matches | Boolean | 1..1 | |
| publication_intent_durable | Boolean | 1..1 | |
| exact_policy_matches | Boolean | 1..1 | |

## Invariants

### BeginGuard

```quire
self.exact_tool_matches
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

### revalidate_published

Pre: PublishedGuard

## States

| State | Description |
|---|---|
| not_started | No key-generation or exact-import attempt |
| awaiting_human | Durable checkpoint precedes one attempt |
| observed_success | Child returned zero; public identity not yet reconciled |
| observed_failure | Child returned nonzero |
| unknown_interaction | Interrupted or attempted enrollment without an exact identity |
| ready_to_publish | Exact public identity validated; policy not published |
| publishing | Durable exact policy intent; bytes may be absent, partial or complete |
| published | Exact identity published into a local digest-bound policy |

## Transitions

| From | To | Trigger | Guard | Emits |
|---|---|---|---|---|
| not_started | awaiting_human | begin | BeginGuard | |
| awaiting_human | observed_success | child_success | | |
| awaiting_human | observed_failure | child_failure | | |
| awaiting_human | unknown_interaction | interrupted | | |
| not_started | not_started | identity_absent | | |
| awaiting_human | unknown_interaction | identity_absent | | |
| observed_success | unknown_interaction | identity_absent | | |
| observed_failure | unknown_interaction | identity_absent | | |
| unknown_interaction | unknown_interaction | identity_absent | | |
| awaiting_human | ready_to_publish | identity_observed | IdentityGuard | |
| observed_success | ready_to_publish | identity_observed | IdentityGuard | |
| observed_failure | ready_to_publish | identity_observed | IdentityGuard | |
| unknown_interaction | ready_to_publish | identity_observed | IdentityGuard | |
| ready_to_publish | ready_to_publish | identity_observed | IdentityGuard | |
| ready_to_publish | publishing | begin_publish | PublishGuard | |
| publishing | publishing | publish_incomplete | | |
| publishing | published | publish_complete | PublishedGuard | |
| published | published | revalidate_published | PublishedGuard | |
