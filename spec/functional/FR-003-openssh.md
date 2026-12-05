---
id: FR-003
title: OpenSSH evidence boundary
type: FR
relationships:
  - target: ix://agent-ix/signet/US-001
    type: satisfies
---
# FR-003: OpenSSH evidence boundary

## Description

When verifying a signature, Signet SHALL delegate SSH formats and cryptography to OpenSSH and report independent observations.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-003-AC-1 | A real software OpenSSH sign/verify roundtrip succeeds; modified message/signature and wrong namespace fail cryptography. | Test |
| FR-003-AC-2 | Trusted principal and actual unique successful stdout fingerprint are checked against independently configured enrollment; mismatch refuses. | Test |
| FR-003-AC-3 | Exact OpenSSH diagnostic records preserve flags unknown versus 00, UP 01, UV 05 and native 21; ambiguous/malformed records remain unknown. | Test |
| FR-003-AC-4 | Declared authenticator class, signature validity, principal trust, UP, UV, renderer binding and helper/display trust remain separate; and_pin means UV by PIN or biometric. | Test |
| FR-003-AC-5 | Verification commands have a deadline and output bound; missing tool, timeout and oversized output return explicit failure without cryptographic success. | Test |
| FR-003-AC-6 | Raw verification API accepts original payload and namespace for future EA extraction; no key/signature/certificate parser is added. | Test |

## Dependencies

[Operator need](../usecase/US-001-signing.md); OpenSSH and the shared Signet statement/session types.
