---
id: FR-002
title: Audience time and replay policy
type: FR
relationships:
  - target: ix://agent-ix/signet/US-001
    type: satisfies
  - {target: 'ix://agent-ix/signet/signet_type_request', type: references}
  - {target: 'ix://agent-ix/signet/signet_acceptance_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_nonce_machine', type: references}
---
# FR-002: Audience time and replay policy

## Description

When a verifier accepts a relay or CLI response, Signet SHALL enforce independently supplied audience, time and durable single-use nonce policy.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-002-AC-1 | Audience mismatch, future issuance, missing/expired expiry, invalid expiry ordering or missing nonce refuses before acceptance. | Test |
| FR-002-AC-2 | After valid cryptography and identity, relay/CLI verification atomically consumes namespace, audience, principal and nonce; duplicate and concurrent acceptance refuse. | Test |
| FR-002-AC-3 | Nonconsuming session inspection never marks a request accepted; counters never supply replay state. | Test |
| FR-002-AC-4 | Replay storage persists receiver-clock high-water and consumed nonce atomically before returning accepted. A later receiver time below high-water refuses, including after expiry pruning. Unsupported versions, malformed entries or more than 8192 live entries refuse; capacity exhaustion never evicts a live nonce. | Test |
| FR-002-AC-5 | The request window is checked again, with the receiver clock read at that moment, in the same locked commit that consumes the nonce; a window that closed during verification refuses and consumes nothing. For an enrollment resolved from identity evidence the same commit checks its purpose, its interval and the digest of each file it was resolved from, also when the purpose is not single-use; a difference refuses `policy/policy` and consumes nothing. | Test |

## Dependencies

[Operator need](../usecase/US-001-signing.md); OpenSSH and the shared Signet statement/session types.
