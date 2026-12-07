---
id: signet_type_response
title: Response
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_signatureentry', type: references}
---
# Response

Strict file response carrying a signature set. The request is the exact shared Request. `signatures` lists one entry per signer of the statement, in the statement's signer order, each role once; a Response is written only when every step of its signing session verified. Strict version 2, at most 1 MiB; unknown fields and any other version refuse.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| version | Integer | 1..1 | min: 2, max: 2 |
| request | Request | 1..1 |  |
| signatures | SignatureEntry | 1..2 | |

## Field Rules

- `signatures`: unique roles, statement signer order

