---
id: US-005
title: Request an approval
type: US
relationships:
  - {target: 'ix://agent-ix/signet/FR-001', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-004', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-006', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-007', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/signet_signing_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_operator_process', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_terminal_machine', type: exercises}
---
# US-005: Request an approval

## Story

**As a** requester
**I want** to state exactly what needs approval and for how long
**So that** the signer reads and signs that and nothing else.

## Context

Actions: `request --statement`, `--profile`, `--policy`, `--output`; the terminal create-request flow with its four purposes.

## Acceptance Examples (Illustrative)

- US-005-EX-1: A complete statement becomes one immutable request with one claim (FR-001-AC-1, FR-004-AC-12).
- US-005-EX-2: An invalid field, an over-budget or unqualified profile, a closed window, a signer other than the enrolled one or an unavailable capability refuses with nothing created (FR-001-AC-4, FR-001-AC-6, FR-004-AC-13, FR-004-AC-15).
- US-005-EX-3: The same exact request cannot be created twice (FR-004-AC-12).
- US-005-EX-4: An unusable output path refuses before the request exists (FR-006-AC-9).
- US-005-EX-5: Back from any field creates nothing (FR-007-AC-7).

## Traceability (Informative)

Transitions: creates a signing session in `not_started`.
