---
id: signet_type_response
title: Response
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_signatureentry', type: references}
---
# Response

Strict file response carrying a signature set. The request is the exact shared Request. The decoder checks shape only: one or two entries, each of a valid role. Which entries a set must hold is decided at acceptance against the receiver's enrollment: an enrolled role with no entry is observed as absent and grades `incomplete`; a role the enrollment does not hold, a role twice, or a companion entry after the primary entry refuses at admission. Signet writes a Response only when every step of its signing session verified, so a Response it writes holds one entry per statement signer in signer order. Strict version 2, at most 1 MiB; unknown fields and any other version refuse.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| version | Integer | 1..1 | min: 2, max: 2 |
| request | Request | 1..1 |  |
| signatures | SignatureEntry | 1..2 | |

## Field Rules

- `signatures`: entries in signing order, companion before primary; a role may be missing, and is then graded at acceptance

