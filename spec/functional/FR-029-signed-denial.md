---
id: FR-029
title: Signed denial and unsigned no-answer
type: FR
relationships:
  - {target: 'ix://agent-ix/signet/US-006', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-007', type: satisfies}
  - {target: 'ix://agent-ix/signet/FR-001', type: references}
  - {target: 'ix://agent-ix/signet/FR-017', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_clidenial', type: references}
---
# FR-029: Signed denial and unsigned no-answer

## Description

When a person denies a CLI approval request, Signet SHALL return a signature by
the same signer set over a denial derived from that exact request, and SHALL
keep it apart from an approval at every point that reads it.

The denial of a Request with purpose `cli_approval` is a Request with purpose
`cli_denial` and profile `full_v2`. It copies the audience, principal, signers,
request id, nonce, issue and expiry times, command and working directory. Its
subject digest is the SHA-256 digest of the signing bytes of the Request it
denies. No other purpose has a denial.

A denial takes the namespace, the single-use nonce entry and the verifier
policy rule of `cli_approval`.

Expiry, withdrawal by the requester and dismissal by the person carry no
signature. Each reaches the requester as `no_answer`.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-029-AC-1 | The derived denial reproduces its golden vector from the approval Request it names. Changing any byte of the approval changes the denial. A Request of another purpose has none. | Test |
| FR-029-AC-2 | Verification and re-evaluation without an expected purpose, `signet verify`, `signet reevaluate` and evidence export refuse a signed denial as `policy/request` before any signature check, and no output calls it approved. With an expected purpose, an approval and a denial each refuse the other. | Test |
| FR-029-AC-3 | Approval and denial of one request share one nonce entry: whichever is accepted second refuses as a replay, also concurrently and in either order. | Test |
| FR-029-AC-4 | A denial is graded by the policy's `cli_approval` rule when it has one, else by the default rule. A policy file that names `cli_denial` refuses. | Test |
| FR-029-AC-5 | Expiry, withdrawal and dismissal make no signature and give `no_answer`. An unsigned or unverified denial is never reported as denied. | Test |
| FR-029-AC-6 | A consumer whose strict types do not know the kind refuses the denial's bytes when it decodes them. | Test |

## Dependencies

FR-001 statements; FR-016 policy rule; FR-017 acceptance; FR-027 and FR-028 for the two sides; [ADR-011](../architecture/ADR-011-approval-routing.md).
