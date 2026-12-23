---
id: FR-028
title: Blocking CLI approval
type: FR
relationships:
  - {target: 'ix://agent-ix/signet/US-005', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-007', type: satisfies}
  - {target: 'ix://agent-ix/signet/FR-002', type: references}
  - {target: 'ix://agent-ix/signet/FR-006', type: references}
  - {target: 'ix://agent-ix/signet/FR-017', type: references}
  - {target: 'ix://agent-ix/signet/signet_outbox_machine', type: references}
---
# FR-028: Blocking CLI approval

## Description

When a command line asks for approval of one exact command, Signet SHALL block
until a verified approval, a verified denial or the end of the request. Each has
its own exit code.

`signet approval request --command <text> --working-directory <dir> --audience <name>`
creates one `cli_approval` request for one approver and waits.
`signet approval wait --request <id>` continues waiting for a request that is
still open. `signet approval exchange` is the link's endpoint: it reads one
Exchange on stdin, writes one ExchangeReply on stdout and never prompts.

An approver is a directory `<home>/approvers/<name>` in the verifier policy
state. The only approver is the default; `--approver` names one of several.
`--lifetime` is 1 to 3,600 seconds and 300 by default. `--subject-digest` is by
default the SHA-256 digest of the RFC8785 object `{command, working_directory}`.
Signet does not run the command.

| Exit | Outcome | Evidence |
|---|---|---|
| 0 | `approved` | the approver's signature verified and the nonce consumed |
| 10 | `denied` | the approver's signature verified and the nonce consumed |
| 11 | `no_answer`, with reason `expired` or `withdrawn` | none; this process's own unsigned statement |

Any other exit is a refusal or failure of FR-006 and carries no payload. Only
exit 0 is an approval.

The exchange process compares an answer with the open requests and stores it.
The waiting process alone verifies it, through the acceptance path of FR-017
with the expected purpose, audience and subject digest, and the replay store of
FR-002.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-028-AC-1 | Approved, denied, expired and withdrawn give exits 0, 10, 11 and 11 with one JSON payload that names the request id, request digest and outcome. Only an approval carries a verdict. Every other end exits 2, 3 or 4 without a payload. | Test |
| FR-028-AC-2 | Stderr states the request id, approver, deadline and outcome, and never the command, the directory or the rendering. | Test |
| FR-028-AC-3 | A forged or altered answer, an answer to another request, an expired answer and an answer lacking a signature or a required device flag never end the wait as approved or denied. A refused answer frees its place, is reported as the last refusal, and a later valid answer is still accepted. | Test |
| FR-028-AC-4 | An approval is returned at most once: the closed state is saved before the result is written, two concurrent waits give one approval and one refusal, and a wait on a closed request refuses. A nonce already consumed closes the request as consumed and refuses as `replay/replay`. | Test |
| FR-028-AC-5 | No approver, several approvers with none named, a name that is not a plain name, and a directory that is not a verifier policy each refuse before any request exists. | Test |
| FR-028-AC-6 | A failure that is not a verdict on the answer (tool, policy, storage, lock or clock) keeps the answer and the open request and reports that failure. A clock earlier than the request's start and an OpenSSH run without a verification result are such failures. An answer that arrives while the clock is behind is not final and is sent again. A later wait accepts the same answer. | Test |
| FR-028-AC-7 | At most 4 requests of a home are open and inside their window; a further one refuses. A request whose process was killed stops counting at expiry, and every record is removed a day after expiry. A lifetime over 3,600 seconds refuses. | Test |
| FR-028-AC-8 | An interrupt while waiting closes the request as withdrawn, and the next exchange no longer lists it. A wait that was killed leaves the request open. | Test |

## Dependencies

[Request](../usecase/US-005-request.md) and [verify](../usecase/US-007-verify.md) use cases; FR-014 for the approver's enrollment; FR-027 for the link; FR-029 for the denial; [ADR-011](../architecture/ADR-011-approval-routing.md).
