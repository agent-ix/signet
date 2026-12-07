---
id: US-003
title: Enroll a signing identity
type: US
relationships:
  - {target: 'ix://agent-ix/signet/FR-003', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-004', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-005', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-006', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-007', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-012', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-015', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/signet_enrollment_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_local_policy_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_key_capability_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_terminal_machine', type: exercises}
---
# US-003: Enroll a signing identity

## Story

**As an** approval operator
**I want** to create one signing key, or select a macOS native identity I already hold, and publish it as my local identity
**So that** requests can name exactly that signer.

## Context

Actions: `enroll` with a software, touch, user-verification or no-touch route, `--principal`, `--policy`; `enroll --mode macos-native` with `--handle`, `--public-key`, `--identity`, `--fingerprint`, which creates no key; the terminal enroll and import flows through confirmation, OpenSSH handoff and publication.

## Acceptance Examples (Illustrative)

- US-003-EX-1: One generation runs and the identity is published into a fresh policy (FR-005-AC-2, FR-005-AC-5).
- US-003-EX-2: An unavailable capability, a missing terminal or an already configured policy refuses before any session or key exists (FR-005-AC-7, FR-005-AC-13).
- US-003-EX-3: Without a local terminal, enrollment refuses before anything starts (FR-004-AC-16).
- US-003-EX-4: Back before confirmation or while entering fields leaves no session (FR-005-AC-13, FR-007-AC-7).
- US-003-EX-5: Cancelling, failing or waiting too long at the OpenSSH prompt restores the terminal, keeps the outcome and never retries (FR-007-AC-3, FR-006-AC-7, NFR-001-AC-3).
- US-003-EX-6: The touch, user-verification and no-touch routes promise different things at acceptance; no-touch promises no human action (FR-003-AC-14).
- US-003-EX-7: A failed generation is never retried; I reconcile or archive it and enroll again (FR-005-AC-16).
- US-003-EX-8: Importing records the exact files and fingerprint of my native identity in one step and publishes them (FR-005-AC-14).
- US-003-EX-9: A missing field, a symlink, a fingerprint mismatch or any key type other than `sk-ecdsa-sha2-nistp256@openssh.com` refuses and leaves no session (FR-005-AC-2, FR-005-AC-13, FR-005-AC-15).
- US-003-EX-10: Off macOS, or without the native library, the import route refuses (FR-005-AC-11).
- US-003-EX-11: I can add a passphrase-protected post-quantum companion to a hardware key; the companion is generated first and the hardware key last, and an interruption between them leaves an enrollment I can continue or archive (FR-015-AC-3, FR-015-AC-5, FR-004-AC-25).
- US-003-EX-12: The Secure Enclave route is shown as classical-256, is never preselected and refuses without a companion (FR-015-AC-2, FR-005-AC-17).

## Traceability (Informative)

Transitions: enrollment `begin`, `step_identity_observed`, `identity_imported`, `child_not_spawned`, `child_success`, `child_failure`, `interrupted`, `identity_observed`, `begin_publish`, `publish_complete`; policy `write_first_file`, `write_second_file`.
