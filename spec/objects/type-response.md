---
id: signet_type_response
title: Response
type: value_object
object: value_object
---
# Response

Strict file response; the request is the exact shared Request and signature is opaque OpenSSH text.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| version | Integer | 1..1 | min: 1, max: 1 |
| request | Request | 1..1 |  |
| signature | String | 1..1 | maxLength: 65536 |

