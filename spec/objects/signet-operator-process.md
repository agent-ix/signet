---
id: signet_operator_process
title: SignetOperatorProcess
type: process
object: process
relationships:
  - {target: 'ix://agent-ix/signet/signet_session_contract', type: operates_on}
  - {target: 'ix://agent-ix/signet/signet_local_policy_machine', type: operates_on}
---
# SignetOperatorProcess

The whole use of Signet by a requester, a signing operator and a receiver. Each step is one core operation reachable from the command line and from the terminal view. The correlation key is the session of the step's irreversible attempt.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| session_id | UUID | 1..1 | identity |
| identity_published | Boolean | 1..1 | |
| signing_session_created | Boolean | 1..1 | |
| response_verified | Boolean | 1..1 | |
| receiver_accepted | Boolean | 1..1 | |

## Invariants

### SessionNeedsPublishedIdentity

```quire
self.signing_session_created implies self.identity_published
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
| export_trust | command | | | Write the public enrollment of the published identity |
| import_trust | command | | | Receiver or requester confirms the fingerprint it obtained separately and creates its own verifier policy |
| request | command | | | Requester turns a statement into a Request file; no local identity or session |
| import_request | command | | | Signer imports the Request file, claims its exact digest once and creates the signing session |
| sign | command | | | Show the exact text, run one OpenSSH child, observe it, reconcile |
| return_response | command | | | Write the Response file for the requester |
| verify | command | | | Receiver grades the signature set and accepts an approved one once with its own audience, clock, enrollment, verifier policy and replay store |
| reevaluate | command | | | Receiver grades a Response again under its current enrollment, verifier policy and clock; consumes nothing |
| export | command | | | Write public evidence after reverification |
| recover | decision | | | After a crash, cancel, timeout or refusal, list sessions and run the operation the core offers, including an explicit retry or archive |
| reset | compensation | | | Manual removal of a damaged policy directory; Signet never removes hardware identities |

## Specification

| Interruption | Durable result | Offered next |
|---|---|---|
| Refusal before begin | not_started, or no session | correct the cause and run the same operation |
| Spawn failure | not_started, new operation id | run the same operation |
| Signing: cancel, signal, nonzero exit, wait limit expired | observed_failure or unknown_interaction | reconcile; retry while the request is unexpired and unsigned; else archive and ask for a new request |
| Signing: signature refused, including a missing flag | observed_failure | archive; ask for a new request |
| Enrollment: failed or interrupted generation | observed_failure or unknown_interaction | reconcile; archive and enroll again |
| Process death during a child | awaiting_human | reconcile |
| Dual signing: stopped after the first signature verified | partially_signed | sign the next step while the request is unexpired; else archive and ask for a new request |
| Dual enrollment: stopped after the first key was recorded | partially_enrolled | generate or import the next key, or archive and enroll again |
| Process death during publication | publishing | publish continuation |
| Process death during request creation | no output file, or the whole Request | create it again to a fresh path |
| Process death during request import | no listed session, possibly a claim naming none | import the request again |
| Process death after request import | a complete not_started session | sign that session, or archive it |
| Process death during trust import | policy incomplete | repeat the import with the same file |
| Verification refused or timed out | receiver state unchanged | verify again |

## Algorithm

1. Inspect capability, enroll and publish one enrollment, of one or two keys, per policy directory.
2. Hand the public enrollment to the receiver; the requester creates a Request file; the signer imports and signs it once.
3. Return the Response; the receiver verifies and accepts it once.
4. Recover by reconciliation; a child command runs again only on an explicit human retry.
