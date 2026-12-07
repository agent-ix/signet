---
id: signet_type_signatureentry
title: SignatureEntry
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_response', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keyrole', type: references}
---
# SignatureEntry

One signature of a Response's signature set. The signature is opaque OpenSSH SSHSIG text over RFC8785 of the Response's Request, in the purpose namespace. It carries no key type: the key type is observed from verification, never read from the entry. Unknown fields refuse.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| role | KeyRole | 1..1 | |
| signature | String | 1..1 | |

## Field Rules

- `signature`: printable ASCII, nonEmpty, maxLength: 65536

