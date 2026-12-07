---
id: US-011
title: Check the macOS helper boundary
type: US
relationships:
  - {target: 'ix://agent-ix/signet/FR-009', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/signet_helper_operation_machine', type: exercises}
---
# US-011: Check the macOS helper boundary

## Story

**As a** platform developer
**I want** the Swift client to read the common prepared bytes and be refused signing
**So that** a native signer starts from proven parity.

## Context

Actions: the qualification client views, `sign`, `cancel` and native error translation.

## Acceptance Examples (Illustrative)

- US-011-EX-1: Each view matches the shared vectors (FR-009-AC-1).
- US-011-EX-2: Bad input, a stale handle or an unknown view refuses without partial output (FR-009-AC-2, FR-009-AC-3).
- US-011-EX-3: Signing refuses as unqualified, or cancelled after cancel (FR-009-AC-5).

## Traceability (Informative)

Transitions: helper `prepare`, `cancel`, `release`.
