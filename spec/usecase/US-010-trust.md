---
id: US-010
title: Publish a public enrollment a receiver can trust
type: US
relationships:
  - {target: 'ix://agent-ix/signet/FR-014', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-002', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-006', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-007', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/signet_local_policy_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_terminal_machine', type: exercises}
---
# US-010: Publish a public enrollment a receiver can trust

## Story

**As an** approval operator
**I want** to publish my public enrollment, containing no private paths, for a receiver to confirm into its own policy
**So that** the receiver can verify my responses without any of my private files.

## Context

Actions: `trust export --policy --output`; `trust import --file --fingerprint --mode --class --policy`, with `--companion-fingerprint` for a dual enrollment, previewing without `--confirm` and writing the previewed bytes with `--confirm <digest>`; the terminal trust flow for both. A receiver with an organisation policy uses `trust import-certificates --file --authority --policy` in the same two steps, and `trust import-revocations --file --authority`.

## Acceptance Examples (Illustrative)

- US-010-EX-1: The exported file names my principal and, for each key, its role, mode, key type, fingerprint and public key line, and no local path (FR-014-AC-1, FR-015-AC-6).
- US-010-EX-2: The receiver imports it only when the fingerprint and mode it expects for every key match, and then verifies with a policy it selected itself (FR-014-AC-2, FR-006-AC-5).
- US-010-EX-3: A tampered or mismatched file writes nothing (FR-014-AC-2).
- US-010-EX-4: The receiver's policy can verify and accept but never sign (FR-014-AC-3).
- US-010-EX-5: An interrupted import is finished by repeating it (FR-014-AC-4).
- US-010-EX-6: With certified keys the receiver types no fingerprint; a revoked or ended certificate stops the next verification (FR-014-AC-6, FR-025-AC-3).

## Traceability (Informative)

Transitions: policy `write_first_file`, `write_trust_record`, `observe_damage`.
