---
id: signet_attempt_process
title: SignetAttemptProcess
type: process
object: process
relationships:
  - {target: 'ix://agent-ix/signet/signet_operator_process', type: operates_on}
  - {target: 'ix://agent-ix/signet/signet_session_contract', type: operates_on}
---
# SignetAttemptProcess

The correlation key identifies one irreversible attempt; it covers that attempt only, while the [operator process](signet-operator-process.md) covers the whole use of Signet. Process coordination calls the shared session contract and the operation-kind state machine; it never retries a child command on its own. A further attempt is a new correlation key, created only by an explicit human retry.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| operation_id | UUID | 1..1 | identity |
| session_id | UUID | 1..1 | |
| child_started | Boolean | 1..1 | |
| start_checkpoint_durable | Boolean | 1..1 | |
| terminal_owned_by_child | Boolean | 1..1 | |
| parent_reads_terminal | Boolean | 1..1 | |
| replay_consumed | Boolean | 1..1 | |
| verification_accepted | Boolean | 1..1 | |

## Invariants

### CheckpointBeforeChild

```quire
self.child_started implies self.start_checkpoint_durable
```

### ExclusiveTerminalOwner

```quire
self.terminal_owned_by_child implies not self.parent_reads_terminal
```

### AcceptanceBeforeReplay

```quire
self.replay_consumed implies self.verification_accepted
```

## Workflow

| Step | Kind | Consumes | Emits | Description |
|---|---|---|---|---|
| select | command | | | Resolve local tool, exact identity and policy; validate the strict Request being imported or the enrollment inputs, and the immutable artifact manifest; establish the signer capability before any claim or session |
| claim | command | | | Persist the exact request digest claim and selected session UUID before creating a signable checkpoint; signing independently requires that exact claim ownership |
| prepare_child | command | | | Decide every refusal that needs no child: capability, helper, prompt route, terminal, platform, existing artifacts |
| checkpoint | command | | | Read every guard fact again under the session lock, then persist the begin transition before any key generation or signature |
| release_terminal | command | | | Stop parent event reads and raw/alternate mode, then inherit the local terminal |
| attempt | wait | | | Exactly one child attempt for the current step's key under the monotonic wait limit; expiry kills and reaps it. A dual enrollment or signing runs the steps from checkpoint to observe once per key, in key order |
| restore_terminal | compensation | | | Reap child and restore terminal on success, failure, signal or cancellation |
| observe | event | | | Record child exit and, for signing, its failure class, independently from operator report and artifact evidence |
| reconcile | decision | | | Inspect exact artifacts; never invoke generate/sign; verify signature or public identity |
| publish | command | | | Enrollment only: publish ready identity into an explicit fresh policy |
| accept | command | | | Receiver verifies independent local trust/audience/clock, then atomically consumes single-use nonce |
| export | command | | | Reverify without consuming nonce; serialize public allowlist only |

## Specification

FR-004 and FR-005 own stage and reconciliation behavior. A session lock spans a whole operation. Exact request claims prevent a second operation in one local home; they are not a global replay defense. Receiver replay acceptance is separate and occurs only after cryptographic validity and local principal trust. Consumption and receiver-clock high-water persist atomically before acceptance returns. A receiver time below persisted high-water refuses, including after expiry pruning. Storage is bounded at 8192 live entries and refuses capacity exhaustion.

## Algorithm

1. Validate local inputs, select tool/provider and immutable signer identity, create UUIDs and fixed artifact references.
2. Persist begin before handing off to OpenSSH. No parent secret reader or transcript exists.
3. Record observed exit; restore terminal even if the child failed. A missing exit is unknown, never inferred cancellation.
4. Reconcile exact artifacts. Enrollment identity readiness and published trust are separate from signing verification.
5. Resume repeats only step 4; an explicit retry starts a new attempt at step 1; acceptance separately enforces receiver trust, audience, time and nonce policy.
