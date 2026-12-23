---
id: signet_type_keybinding
title: KeyBinding
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/FR-024', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_enrollmentchallenge', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_publickey', type: references}
---
# KeyBinding

The statement that a login's nonce covers and that every key of the set signs. Strict JSON; unknown and repeated fields refuse. Its bytes are the RFC 8785 form.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| version | Integer | 1..1 | min: 1, max: 1 |
| authority | String | 1..1 | nonEmpty |
| issuer | String | 1..1 | nonEmpty |
| principal | String | 1..1 | nonEmpty |
| device | String | 1..1 | nonEmpty |
| challenge | String | 1..1 | nonEmpty |
| issued_at | Integer | 1..1 | min: 0 |
| expires_at | Integer | 1..1 | min: 1 |
| keys | PublicKey | 1..2 | |

## Field Rules

- `authority`: the name of the certificate authority, or of the receiver that enrolls for itself
- `challenge`, `issued_at`, `expires_at`: copied from the challenge
- `keys`: signing order, companion first, primary last

The enrollment request that travels to the verifier holds exactly the KeyBinding, the ID token and one signature per key in the same order. It has no field for a key set of the provider.
