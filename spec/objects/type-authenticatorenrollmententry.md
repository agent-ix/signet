---
id: signet_type_authenticatorenrollmententry
title: AuthenticatorEnrollmentEntry
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_authenticatorenrollment', type: references}
  - {target: 'ix://agent-ix/signet/FR-003', type: references}
---
# AuthenticatorEnrollmentEntry

One key of the shared EA-readable declared metadata. Unknown fields refuse.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| principal | String | 1..1 | |
| role | KeyRole | 1..1 | |
| key_type | KeyType | 1..1 | |
| key_fingerprint | String | 1..1 | |
| authenticator_class | AuthenticatorClass | 1..1 | |

## Field Rules

- `principal`: nonEmpty, the allowed-signers principal of the key
- `key_type`: not a rejected tier
- `key_fingerprint`: canonical OpenSSH SHA256 fingerprint, unique in the document
- `authenticator_class`: declared

