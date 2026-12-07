---
id: US-006
title: Read and sign a request
type: US
relationships:
  - {target: 'ix://agent-ix/signet/FR-001', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-004', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-006', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-007', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-011', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-003', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-012', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-015', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/signet_signing_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_key_capability_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_terminal_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_agent_qualification_machine', type: exercises}
---
# US-006: Read and sign a request

## Story

**As an** approval operator
**I want** to read the exact text of a request, sign it once and hand the response back
**So that** the requester can rely on what I approved.

## Context

Actions: `sign --session` or `--request`, `--policy`, `--reported-action`, `--output`; `retry` and `archive`; writing a verified response again; the terminal sign flow with confirmation, handoff, report, request import and response output.

## Acceptance Examples (Illustrative)

- US-006-EX-1: One child signs, the signature is verified and the Response can be returned from either interface (FR-004-AC-3, FR-006-AC-8, FR-007-AC-11).
- US-006-EX-2: An expired request, a request naming another signer, an unavailable capability, a changed tool or identity, a missing claim or a missing terminal refuses without starting a child (FR-004-AC-13, FR-004-AC-15, FR-004-AC-16).
- US-006-EX-3: Back at confirmation starts nothing (FR-007-AC-7).
- US-006-EX-4: Cancel, a refused PIN, nonzero exit or an expired wait is reported as an attempt with its session and outcome, never as a storage fault, and is not repeated on its own (FR-012-AC-6, NFR-001-AC-3, FR-004-AC-2).
- US-006-EX-5: My report is recorded only after the attempt began and never changes the evidence (FR-004-AC-5, FR-004-AC-20).
- US-006-EX-6: Both interfaces refuse the same cases with the same code (FR-012-AC-2).
- US-006-EX-7: After a failed attempt that left no signature I can retry the same request myself while it is unexpired (FR-004-AC-21).
- US-006-EX-8: A signature without the touch or PIN my enrolled mode promises is refused (FR-003-AC-14).
- US-006-EX-9: With a companion I sign the same text twice, the companion first and the hardware key last; I see every signer before confirming, and an interruption between the two leaves a session that signs only the missing step and returns no partial response (FR-015-AC-7, FR-015-AC-10, FR-004-AC-24).

## Traceability (Informative)

Transitions: signing `begin`, `step_verified`, `child_not_spawned`, `child_success`, `child_failure`, `interrupted`, `signature_verified`, `signature_rejected`, `signature_absent`, `retry`; terminal `hand_off`, `restore`. The software agent route drives the same transitions.
