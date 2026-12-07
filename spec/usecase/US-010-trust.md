---
id: US-010
title: Trust an approver
type: US
relationships:
  - {target: 'ix://agent-ix/signet/FR-002', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-005', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/signet_local_policy_machine', type: exercises}
---
# US-010: Trust an approver

## Story

**As a** receiver
**I want** to obtain an approver's public identity as my own trusted policy
**So that** I can verify their responses without their private files.

## Context

No Signet action does this. A receiver is given a policy directory by hand, and its enrollment record names the approver's private paths.

## Acceptance Examples (Illustrative)

- US-010-EX-1: A receiver verifies with a policy it selected itself (FR-006-AC-5).
- US-010-EX-2: A mismatched or damaged pair refuses (FR-005-AC-3).

## Traceability (Informative)

No transition. This story has no action and is recorded as a gap.
