---
id: FR-012
title: Core owned admission and recovery
type: FR
relationships:
  - {target: 'ix://agent-ix/signet/US-001', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-003', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-006', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-009', type: satisfies}
  - {target: 'ix://agent-ix/signet/signet_type_errorcode', type: references}
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
  - {target: 'ix://agent-ix/signet/signet_session_contract', type: references}
  - {target: 'ix://agent-ix/signet/signet_signing_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_enrollment_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_terminal_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_operator_process', type: references}
  - {target: 'ix://agent-ix/signet/signet_attempt_process', type: references}
---
# FR-012: Core owned admission and recovery

## Description

When a driver asks for an operation, the Signet core SHALL decide admission from the saved kind, stage and guard observations.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-012-AC-1 | One core definition answers which operations a saved session offers and which home-level operations the selected policy offers; it matches both offered-operations tables for every kind, stage and policy state. | Test |
| FR-012-AC-2 | The command line and the terminal view call the same core operations and receive the same typed refusal for the same inputs; neither reads a stage or record field to decide admission. | Test |
| FR-012-AC-3 | The next action shown for a session is derived from its kind and stage by one core function and is not stored as free text. | Test |
| FR-012-AC-4 | Every refusal decided without a child process leaves the session, request claim, nonce store and policy unchanged. | Test |
| FR-012-AC-5 | For every reachable stage and interruption point, an offered operation leads onward or archives the session, or the answer names the manual reset of a damaged policy; a sequence of operations never yields a stage outside the lifecycle tables. | Test |
| FR-012-AC-6 | A failed, cancelled or timed-out attempt returns a typed result carrying the session summary, the child outcome (not spawned, exited with its failure class, signalled or timed out) and, when present, the Response. The failure class comes only from the signing machine's class table, with unknown_failure otherwise. The result is a refusal with code attempt_failed, cancelled or timeout. Neither a missing signature nor any other failure to read a file the child was to make is reported as a storage failure. | Test |

## Dependencies

[Durable sessions](FR-004-sessions.md) own persistence. [CLI contract](FR-006-cli.md) and [terminal experience](FR-007-tui.md) are the drivers.
