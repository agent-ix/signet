---
id: FR-009
title: macOS helper qualification boundary
type: FR
relationships:
  - target: ix://agent-ix/signet/US-001
    type: satisfies
  - target: ix://agent-ix/signet/signet_type_request
    type: references
  - target: ix://agent-ix/signet/signet_type_displaybinding
    type: references
  - {target: 'ix://agent-ix/signet/signet_helper_operation_machine', type: references}
---
# FR-009: macOS helper qualification boundary

## Description

When a qualification client submits a request, the macOS helper boundary SHALL prepare the request through the common Signet implementation before exposing its rendered or canonical bytes.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-009-AC-1 | A statically linked Swift client obtains the common canonical statement, canonical Request, rendered text, display digest and namespace for every literal shared vector, including release, package and the CLI denial, in both supported profiles. The client uses the shared Rust statement decoder and renderer for these values. | Test |
| FR-009-AC-2 | Preparation refuses unknown/duplicate fields, input above 1 MiB, mutated bindings, unqualified OS profiles, unsupported ABI versions and an expected fingerprint differing from that of the Request's primary signer, the only step the native helper signs, before allocating an operation handle. | Test |
| FR-009-AC-3 | The generated versioned C ABI borrows bounded input buffers only during a call, copies output only into sufficient caller-owned buffers, and refuses null buffers with nonzero lengths or unknown view selectors without partial output. | Test |
| FR-009-AC-4 | At most one operation is admitted; handles identify one generation, cancellation is idempotent, canceled operations cannot expose prepared bytes or sign, release invalidates the generation, and stale/double-released handles refuse. | Test |
| FR-009-AC-5 | Signing returns the common unqualified refusal without creating a key, entering native authentication, beginning a durable signing attempt or emitting a signature; cancellation returns cancelled instead. No runtime flag enables signing or trusted-display capability. | Test |
| FR-009-AC-6 | Native error translation uses the exact domain and numeric code: biometric lockout maps to biometric_lockout, user cancellation/fallback to cancelled, interrupted/invalidated context to interrupted, and other conditions to unavailable; arbitrary descriptions and unknown domain/code pairs cannot choose a success or lockout result. | Test |

## Dependencies

[Canonical statements](FR-001-statements.md), [OpenSSH evidence](FR-003-openssh.md), [durable sessions](FR-004-sessions.md) and [the shared protocol](../../docs/protocol.md) own the portable definitions. This requirement covers non-signing qualification software. Native key isolation, OS prompt budgets, actual prompt/cancel/fallback behavior and trusted-display signing require separate measured qualification before production signing is introduced.
