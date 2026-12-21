---
id: US-005
title: Request an approval
type: US
relationships:
  - {target: 'ix://agent-ix/signet/FR-001', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-004', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-006', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-007', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/signet_session_contract', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_operator_process', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_terminal_machine', type: exercises}
---
# US-005: Request an approval

## Story

**As a** requester
**I want** to state exactly what needs approval and for how long
**So that** the signer reads and signs that and nothing else.

## Context

Use `request --statement` with `--profile` and `--output` for any purpose,
including release and package. The terminal create-request form covers EA
approval, manual attestation, relay instruction and CLI approval. The requester
names the signer from the signer's public enrollment and needs no identity,
policy or session of its own.

## Acceptance Examples (Illustrative)

- US-005-EX-1: A complete statement becomes one immutable Request file, on a host with no signer at all (FR-001-AC-1, FR-004-AC-23).
- US-005-EX-2: An invalid field, an over-budget or unqualified profile or a closed window refuses with nothing written (FR-001-AC-4, FR-001-AC-6, FR-004-AC-23).
- US-005-EX-3: Creating a request leaves no session or claim in my home (FR-004-AC-23).
- US-005-EX-4: An unusable output path refuses with no other effect (FR-006-AC-9).
- US-005-EX-5: Back from any field creates nothing (FR-007-AC-7).

## Traceability (Informative)

No lifecycle transition: creating a request changes no saved state.
