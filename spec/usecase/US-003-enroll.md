---
id: US-003
title: Enroll a new identity
type: US
relationships:
  - {target: 'ix://agent-ix/signet/FR-003', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-004', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-005', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-006', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-007', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-012', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/signet_enrollment_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_local_policy_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_key_capability_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_terminal_machine', type: exercises}
---
# US-003: Enroll a new identity

## Story

**As an** approval operator
**I want** to create one signing key and publish it as my local identity
**So that** requests can name exactly that signer.

## Context

Actions: `enroll` with a software, touch, user-verification or no-touch route, `--principal`, `--policy`, `--batch-fixture`; the terminal enroll flow through confirmation, OpenSSH handoff and publication.

## Acceptance Examples (Illustrative)

- US-003-EX-1: One generation runs and the identity is published into a fresh policy (FR-005-AC-2, FR-005-AC-5).
- US-003-EX-2: An unavailable capability, a missing terminal or an already configured policy refuses before any session or key exists (FR-005-AC-7, FR-005-AC-13).
- US-003-EX-3: Batch mode with a security-key route refuses before anything starts (NFR-001-AC-2, FR-004-AC-16).
- US-003-EX-4: Back before confirmation leaves no session (FR-005-AC-13, FR-007-AC-7).
- US-003-EX-5: Cancelling or failing at the OpenSSH prompt restores the terminal, keeps the outcome and never retries (FR-007-AC-3, FR-006-AC-7, FR-004-AC-2).
- US-003-EX-6: The touch, user-verification and no-touch routes promise different things at acceptance; no-touch promises no human action (FR-003-AC-14).
- US-003-EX-7: A failed generation is never retried; I reconcile or archive it and enroll again (FR-004-AC-22).

## Traceability (Informative)

Transitions: enrollment `begin`, `child_not_spawned`, `child_success`, `child_failure`, `interrupted`, `identity_observed`, `begin_publish`, `publish_complete`; policy `write_first_file`, `write_second_file`.
