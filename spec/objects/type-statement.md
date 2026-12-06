---
id: signet_type_statement
title: Statement
type: value_object
object: value_object
---
# Statement

All displayed meaning is owned here. Times are exact JSON integers; expiry is exclusive. Relay and CLI variants require nonce and expiry.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| version | Integer | 1..1 | min: 1, max: 1 |
| purpose | Purpose | 1..1 |  |
| audience | String | 1..1 |  |
| subject_digest | String | 1..1 |  |
| principal | String | 1..1 |  |
| signer_fingerprint | String | 1..1 |  |
| request_id | String | 1..1 |  |
| nonce | String | 0..1 |  |
| issued_at | Integer | 1..1 | min: 0, max: 9007199254740991 |
| expires_at | Integer | 0..1 | min: 0, max: 9007199254740991 |

