---
id: FR-008
title: Public evidence allowlist
type: FR
relationships:
  - target: ix://agent-ix/signet/US-001
    type: satisfies
  - {target: 'ix://agent-ix/signet/signet_type_response', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_acceptanceverdict', type: references}
---
# FR-008: Public evidence allowlist

## Description

When an operator exports evidence, Signet SHALL serialize only reviewed public fields.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-008-AC-1 | Export of a verified session includes the strict request/response with its whole signature set, each key's public fingerprint and key type, the AcceptanceVerdict of re-evaluation under the exporting side's enrollment and verifier policy, including its applied policy source, digest, rule and evaluation instant, and artifact digests from fixed fields; unrelated files, private handles, raw logs, serials and operator text never enter it. | Test |
| FR-008-AC-2 | Export verifies artifacts and refuses changed signatures and any session not in verified, including partially_signed, and any CLI denial; output is evidence rather than an independently authenticated trust anchor. | Test |

## Dependencies

[Operator need](../usecase/US-001-signing.md); OpenSSH and the shared Signet statement/session types.
