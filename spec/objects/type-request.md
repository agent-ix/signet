---
id: signet_type_request
title: Request
type: value_object
object: value_object
---
# Request

The exact canonical signed request. Unknown fields refuse. The statement protocol and golden vectors define byte-level JCS rules.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| version | Integer | 1..1 | min: 1, max: 1 |
| statement | Statement | 1..1 |  |
| display | DisplayBinding | 1..1 |  |

