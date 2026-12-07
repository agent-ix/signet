---
id: signet_type_request
title: Request
type: value_object
object: value_object
---
# Request

The exact canonical signed request. Strict version 2; unknown fields and any other version refuse. Every signature of a set signs RFC8785 of this whole Request in the purpose namespace. The byte-level JCS rules and the golden vectors are in the [golden vectors](../assurance/golden-vectors.md).

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| version | Integer | 1..1 | min: 2, max: 2 |
| statement | Statement | 1..1 |  |
| binding | DisplayBinding | 1..1 |  |
