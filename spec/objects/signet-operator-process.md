---
id: signet_operator_process
title: SignetOperatorProcess
type: process
object: process
---
# SignetOperatorProcess

The whole use of Signet by an operator and a receiver. Each step is one core operation reachable from the command line and, for operator steps, from the terminal view. The correlation key is the session of the step's irreversible attempt.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| session_id | UUID | 1..1 | identity |
| identity_published | Boolean | 1..1 | |
| request_created | Boolean | 1..1 | |
| response_verified | Boolean | 1..1 | |
| receiver_accepted | Boolean | 1..1 | |

## Invariants

### RequestNeedsPublishedIdentity

```quire
self.request_created implies self.identity_published
```

### AcceptanceNeedsVerification

```quire
self.receiver_accepted implies self.response_verified
```

## Workflow

| Step | Kind | Consumes | Emits | Description |
|---|---|---|---|---|
| install | command | | | Install the binary; select home, tool and policy by flag, environment, named config or default; no state is created |
| inspect | command | | | Capability report for the selected tool; writes nothing |
| enroll | command | | | Preflight every input, create the session, generate once or import an existing native identity |
| publish | command | | | Publish the exact identity into a fresh policy directory |
| share_trust | command | | | Outside Signet: the receiver is given the policy directory by the operator |
| request | command | | | Create a request, or import a request file; claim its exact digest once |
| sign | command | | | Show the exact text, run one OpenSSH child, observe it, reconcile |
| return_response | command | | | Write the Response file for the requester |
| verify | command | | | Receiver verifies and accepts once with its own audience, clock, policy and replay store |
| export | command | | | Write public evidence after reverification |
| recover | decision | | | After a crash, cancel, timeout or refusal, list sessions and run the operation the core offers, including an explicit retry or archive |
| reset | compensation | | | Manual removal of a damaged policy directory; Signet never removes hardware identities |

## Specification

| Interruption | Durable result | Offered next |
|---|---|---|
| Refusal before begin | not_started, or no session | correct the cause and run the same operation |
| Spawn failure | not_started, new operation id | run the same operation |
| Signing: cancel, signal, nonzero exit, batch timeout | observed_failure or unknown_interaction | reconcile; retry while the request is unexpired and unsigned; else archive and ask for a new request |
| Signing: signature refused, including a missing flag | observed_failure | archive; ask for a new request |
| Enrollment: failed or interrupted generation | observed_failure or unknown_interaction | reconcile; archive and enroll again |
| Process death during a child | awaiting_human | reconcile |
| Process death during publication | publishing | publish continuation |
| Process death during request creation | no listed session, possibly a claim naming none, or a complete not_started session | repeat the request |
| Verification refused or timed out | receiver state unchanged | verify again |

## Algorithm

1. Inspect capability, enroll and publish one identity per policy directory.
2. Create or import a request and sign it once.
3. Return the Response; the receiver verifies and accepts it once.
4. Recover by reconciliation; a child command runs again only on an explicit human retry.
