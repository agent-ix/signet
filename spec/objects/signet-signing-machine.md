---
id: signet_signing_machine
title: SignetSigningLifecycle
type: state_machine
object: state_machine
---
# SignetSigningLifecycle

One typed transition table in `session` owns both operation-kind lifecycles. This signing view describes its Sign rows. Stage changes are inaccessible through the public mutable API; every transition checks this table. Command exit and operator action are independent fields, not transition inputs. An absent signature after observation is an artifact refusal, not a state transition.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| exact_request_matches | Boolean | 1..1 | |
| exact_identity_matches | Boolean | 1..1 | |
| exact_tool_matches | Boolean | 1..1 | |
| signature_valid | Boolean | 1..1 | |
| principal_trusted | Boolean | 1..1 | |
| render_binding_matches | Boolean | 1..1 | |

## Invariants

### BeginGuard

```quire
self.exact_request_matches and self.exact_identity_matches and self.exact_tool_matches
```

### VerificationGuard

```quire
self.exact_request_matches and self.exact_identity_matches and self.exact_tool_matches and self.render_binding_matches and self.signature_valid and self.principal_trusted
```

## Operations

### begin

Pre: BeginGuard

### child_success

### child_failure

### interrupted

### signature_verified

Pre: VerificationGuard

### signature_rejected

### signature_absent

## States

| State | Description |
|---|---|
| not_started | No child has started; explicit signing remains possible |
| awaiting_human | Durable checkpoint precedes exactly one child attempt |
| observed_success | Child exit zero, artifacts not yet verified |
| observed_failure | Child nonzero or verifier refused the observed signature |
| unknown_interaction | Interrupted or attempted operation without a signature |
| verified | Exact signature cryptography and local identity verified; no human action inferred |

## Transitions

| From | To | Trigger | Guard | Emits |
|---|---|---|---|---|
| not_started | awaiting_human | begin | BeginGuard | |
| awaiting_human | observed_success | child_success | | |
| awaiting_human | observed_failure | child_failure | | |
| awaiting_human | unknown_interaction | interrupted | | |
| not_started | not_started | signature_absent | | |
| awaiting_human | unknown_interaction | signature_absent | | |
| observed_success | unknown_interaction | signature_absent | | |
| observed_failure | unknown_interaction | signature_absent | | |
| unknown_interaction | unknown_interaction | signature_absent | | |
| awaiting_human | verified | signature_verified | VerificationGuard | |
| observed_success | verified | signature_verified | VerificationGuard | |
| observed_failure | verified | signature_verified | VerificationGuard | |
| unknown_interaction | verified | signature_verified | VerificationGuard | |
| verified | verified | signature_verified | VerificationGuard | |
| awaiting_human | observed_failure | signature_rejected | | |
| observed_success | observed_failure | signature_rejected | | |
| observed_failure | observed_failure | signature_rejected | | |
| unknown_interaction | observed_failure | signature_rejected | | |
| verified | observed_failure | signature_rejected | | |
