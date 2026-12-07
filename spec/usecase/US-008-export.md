---
id: US-008
title: Export public evidence
type: US
relationships:
  - {target: 'ix://agent-ix/signet/FR-006', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-007', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-008', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/signet_signing_machine', type: exercises}
---
# US-008: Export public evidence

## Story

**As an** approval operator
**I want** a file holding only the public facts of a signature
**So that** I can keep or share it without exposing private paths or handles.

## Context

Actions: `evidence export --session --policy --output`; the terminal export flow.

## Acceptance Examples (Illustrative)

- US-008-EX-1: A verified session is reverified and only allowlisted fields are written (FR-008-AC-1).
- US-008-EX-2: An unverified, changed or enrollment session refuses without changing it (FR-008-AC-2, FR-007-AC-10).
- US-008-EX-3: An unusable output path refuses with no other effect (FR-006-AC-9).
- US-008-EX-4: A later OpenSSH upgrade does not block export of a verified session (FR-004-AC-19).
- US-008-EX-5: Back from the picker or path field writes nothing (FR-007-AC-7).

## Traceability (Informative)

Transitions: signing `signature_verified` from `verified`. Evidence is not a Response; returning the response belongs to US-006.
