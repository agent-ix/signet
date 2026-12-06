---
id: FR-008
title: Public evidence allowlist
type: FR
relationships:
  - target: ix://agent-ix/signet/US-001
    type: satisfies
  - {target: 'ix://agent-ix/signet/signet_type_response', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_publicverification', type: references}
---
# FR-008: Public evidence allowlist

## Description

When an operator exports evidence, Signet SHALL serialize only reviewed public fields.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-008-AC-1 | Export includes strict request/response, public fingerprint, sanitized verification observations and artifact digests from fixed fields; unrelated files, private handles, raw logs, serials and operator text never enter it. | Test |
| FR-008-AC-2 | Export verifies artifacts and refuses changed or incomplete signatures; output is evidence rather than an independently authenticated trust anchor. | Test |

## Dependencies

[Operator need](../usecase/US-001-signing.md); OpenSSH and the shared Signet statement/session types.
