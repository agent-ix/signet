---
id: US-009
title: See saved work and recover it
type: US
relationships:
  - {target: 'ix://agent-ix/signet/FR-004', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-006', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-007', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-012', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/NFR-001', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/signet_signing_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_enrollment_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_local_policy_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_terminal_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_operator_process', type: exercises}
---
# US-009: See saved work and recover it

## Story

**As an** approval operator
**I want** to see every saved operation and its next step after anything goes wrong
**So that** nothing is lost, stranded or silently repeated.

## Context

Actions: `status`, `status --session`, `resume`, `retry`, `archive`, `enroll --session`; the terminal status and resume flow with its publish confirmation; manual reset of a damaged policy.

## Acceptance Examples (Illustrative)

- US-009-EX-1: Every session is listed, including busy or unreadable ones, with kind, stage and next step (FR-006-AC-6, FR-012-AC-3).
- US-009-EX-2: Resume verifies an existing signature or identity and never generates or signs (FR-004-AC-2, FR-004-AC-9).
- US-009-EX-3: An interrupted publication continues only on explicit request, at the same destination; declining leaves it for later (FR-004-AC-10).
- US-009-EX-4: A crash at any write leaves a repeatable or continuable state (FR-004-AC-17, FR-012-AC-5).
- US-009-EX-5: A second process holding a session is refused as locked (FR-004-AC-4).
- US-009-EX-6: Changed artifacts or a foreign signature refuse; I can archive the session, which keeps its request claim (FR-004-AC-3, FR-004-AC-18, FR-004-AC-22).
- US-009-EX-7: Back from the session list or publish confirmation changes nothing further (FR-007-AC-7).
- US-009-EX-8: A failed signing attempt with no signature offers retry while unexpired, and archive (FR-004-AC-21, FR-004-AC-22).

## Traceability (Informative)

Transitions: signing and enrollment reconciliation events, signing `retry`, `publish_incomplete`, `publish_complete`, `revalidate_published`; policy `observe_damage`. Manual reset of a damaged policy has no product operation.
