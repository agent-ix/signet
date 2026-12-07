---
id: US-007
title: Verify and accept a response
type: US
relationships:
  - {target: 'ix://agent-ix/signet/FR-002', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-003', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-006', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-007', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-016', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-017', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/signet_acceptance_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_nonce_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_local_policy_machine', type: exercises}
---
# US-007: Verify and accept a response

## Story

**As a** receiver
**I want** to check a response against my own trust, audience and clock
**So that** an approval is accepted only from the right signer, in time and once.

## Context

Actions: `verify --response --audience`, `--policy`, `--verifier-policy`; `reevaluate` with the same inputs; the terminal verify flow.

## Acceptance Examples (Illustrative)

- US-007-EX-1: A good response is accepted and its single-use nonce consumed (FR-002-AC-2, FR-003-AC-2).
- US-007-EX-2: A wrong audience, closed window, changed binding or unrecognized key type refuses before acceptance (FR-002-AC-1, FR-003-AC-12).
- US-007-EX-3: A bad signature or untrusted signer reports accepted false and consumes nothing (FR-003-AC-1, FR-002-AC-3).
- US-007-EX-4: A second acceptance, a clock behind the high-water or a full store refuses (FR-002-AC-2, FR-002-AC-4).
- US-007-EX-5: Verification needs no FIDO provider and no device (FR-003-AC-13).
- US-007-EX-6: Back from the path or audience field reads and consumes nothing (FR-007-AC-7).
- US-007-EX-7: A valid, trusted signature without the flags my enrolled mode requires is refused and consumes nothing (FR-003-AC-14).
- US-007-EX-8: A window that closes while the signature is being checked refuses (FR-002-AC-5).
- US-007-EX-9: I get a named grade with one observation per enrolled key: a missing or bad companion, a key type other than the enrolled one or a key below my policy is never approved and consumes nothing (FR-017-AC-1, FR-017-AC-9, FR-016-AC-6).
- US-007-EX-10: I choose my own verifier policy; with none, any non-rejected key type at classical-256 or above is approved (FR-016-AC-3, FR-016-AC-4).
- US-007-EX-11: I can grade an old response again under today's policy and clock without consuming anything; nothing keeps an old grade (FR-017-AC-6, FR-016-AC-8).

## Traceability (Informative)

Transitions: acceptance `admit`, `open_set`, `observe_signature`, `grade`, `accept`, `refuse`; nonce `consume`, `prune`.
