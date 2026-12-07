---
id: US-004
title: Import an existing identity
type: US
relationships:
  - {target: 'ix://agent-ix/signet/FR-004', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-005', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-006', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-007', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/signet_enrollment_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_local_policy_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_key_capability_machine', type: exercises}
---
# US-004: Import an existing identity

## Story

**As an** approval operator with a macOS native identity
**I want** to select that exact identity without creating a key
**So that** Signet uses the key I already hold.

## Context

Actions: `enroll --mode macos-native` with `--handle`, `--public-key`, `--identity`, `--fingerprint`; the terminal import route.

## Acceptance Examples (Illustrative)

- US-004-EX-1: The exact files and fingerprint are recorded in one step and published (FR-005-AC-14).
- US-004-EX-2: A missing field, a symlink, a fingerprint mismatch or any key type other than `sk-ecdsa-sha2-nistp256@openssh.com` refuses and leaves no session (FR-005-AC-2, FR-005-AC-13, FR-005-AC-15).
- US-004-EX-3: Off macOS, or without the native library, the route refuses (FR-005-AC-11).
- US-004-EX-4: Back while entering fields leaves no session (FR-005-AC-13).

## Traceability (Informative)

Transitions: enrollment `identity_imported`, `begin_publish`, `publish_complete`; capability `observe_native_library`. No route imports any other kind of existing key.
