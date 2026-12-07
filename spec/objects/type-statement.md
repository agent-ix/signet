---
id: signet_type_statement
title: Statement
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_signerkey', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_purpose', type: references}
---
# Statement

All displayed meaning is owned here. Times are exact JSON integers; expiry is exclusive. Relay and CLI variants require nonce and expiry. `signers` names every key the signer must sign with, in signing order, exactly as the signer's public enrollment lists them; a set with no primary, a primary that is not last, two keys of one role or a fingerprint listed twice refuses. Strict version 2; no other version is read.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| version | Integer | 1..1 | min: 2, max: 2 |
| purpose | Purpose | 1..1 |  |
| audience | String | 1..1 |  |
| subject_digest | String | 1..1 |  |
| principal | String | 1..1 |  |
| signers | SignerKey | 1..2 | |
| request_id | String | 1..1 |  |
| nonce | String | 0..1 |  |
| issued_at | Integer | 1..1 | min: 0, max: 9007199254740991 |
| expires_at | Integer | 0..1 | min: 0, max: 9007199254740991 |

## Field Rules

- `signers`: signing order, primary last

