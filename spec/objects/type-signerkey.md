---
id: signet_type_signerkey
title: SignerKey
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_statement', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keyrole', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keytype', type: references}
---
# SignerKey

One key a statement asks to sign, as the requester read it from the signer's public enrollment. Unknown fields refuse.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| role | KeyRole | 1..1 | |
| key_type | KeyType | 1..1 | |
| fingerprint | String | 1..1 | |

## Field Rules

- `key_type`: not a rejected tier
- `fingerprint`: canonical OpenSSH SHA256 fingerprint

