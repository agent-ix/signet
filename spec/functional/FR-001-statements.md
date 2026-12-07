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
  - {target: 'ix://agent-ix/signet/signet_type_signerkey', type: references}
  - {target: 'ix://agent-ix/signet/signet_golden_vectors', type: references}
---
# FR-001: Canonical statements

## Description

When a caller creates a request, Signet SHALL bind a strict purpose-specific statement and deterministic rendering using RFC8785 and SHA-256.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-001-AC-1 | All four purposes serialize through one strict version-2 shared type; any other version refuses; unknown fields, invalid digests, control/non-ASCII action text, invalid exact-integer time values and missing purpose details refuse. | Test |
| FR-001-AC-2 | RFC8785 UTF-16 property ordering and ECMAScript numeric vectors produce their published canonical bytes. | Test |
| FR-001-AC-3 | Each purpose has a distinct standalone SSHSIG namespace, signet.ea-approval.v2, signet.manual-attestation.v2, signet.relay-instruction.v2 and signet.cli-approval.v2, used by every signature of a set; Git tag verification retains git and original tag bytes. `engineering-assurance-second-signature`, which the signer line also permits (FR-015-AC-6), is no purpose's namespace: a signature of a Request made in it completes no signing step and no Response holding it is accepted. | Test |
| FR-001-AC-4 | full_v2 includes every statement field, with one `Signer: <role> <key_type> <fingerprint>` line per signer in signer order; summary64_v2 names complete action, target and 8-hex statement code within 64 characters, refusing over-budget meaning. | Test |
| FR-001-AC-5 | Renderer version 2, selected profile and SHA-256 of rendered UTF-8 text are signed; mutation of statement or binding refuses re-render verification. | Test |
| FR-001-AC-6 | OS prompt profiles refuse until qualified measurements exist; no current result claims trusted display. | Test |
| FR-001-AC-7 | The statements, canonical bytes, renderings, text digests, Request bytes and Request digests of the golden vectors file are reproduced exactly, and its signatures verify over those Request bytes with their listed keys and namespaces. | Test |

## Dependencies

[Operator need](../usecase/US-001-signing.md); OpenSSH and the shared Signet statement/session types.
