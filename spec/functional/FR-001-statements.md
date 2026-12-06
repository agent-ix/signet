---
id: FR-001
title: Canonical statements
type: FR
relationships:
  - target: ix://agent-ix/signet/US-001
    type: satisfies
  - {target: 'ix://agent-ix/signet/signet_type_statement', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_request', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_displaybinding', type: references}
---
# FR-001: Canonical statements

## Description

When a caller creates a request, Signet SHALL bind a strict purpose-specific statement and deterministic rendering using RFC8785 and SHA-256.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-001-AC-1 | All four purposes serialize through one strict version-1 shared type; unknown fields, invalid digests, control/non-ASCII action text, invalid exact-integer time values and missing purpose details refuse. | Test |
| FR-001-AC-2 | RFC8785 UTF-16 property ordering and ECMAScript numeric vectors produce their published canonical bytes. | Test |
| FR-001-AC-3 | Each purpose has a distinct standalone SSHSIG namespace; Git tag verification retains git and original tag bytes. | Test |
| FR-001-AC-4 | Full-v1 includes every statement field; summary64-v1 names complete action, target and 8-hex statement code within 64 characters, refusing over-budget meaning. | Test |
| FR-001-AC-5 | Renderer version, selected profile and SHA-256 of rendered UTF-8 text are signed; mutation of statement or binding refuses re-render verification. | Test |
| FR-001-AC-6 | OS prompt profiles refuse until qualified measurements exist; no current result claims trusted display. | Test |

## Dependencies

[Operator need](../usecase/US-001-signing.md); OpenSSH and the shared Signet statement/session types.
