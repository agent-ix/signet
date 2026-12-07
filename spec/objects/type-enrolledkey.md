---
id: signet_type_enrolledkey
title: EnrolledKey
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_enrollment', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_publickey', type: references}
---
# EnrolledKey

One key of a signer's private enrollment: its public facts and the local references used to sign with it. The references are never exported. Unknown fields refuse.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| public | PublicKey | 1..1 | |
| handle | String | 1..1 | |
| public_key | String | 1..1 | |
| native_identity | String | 0..1 | |
| passphrase_protected | Boolean | 1..1 | |

## Field Rules

- `handle`: canonical local path of the key file or native handle; never read for a native handle
- `public_key`: canonical local path of the public key file
- `native_identity`: exact native identity reference; present exactly for macos_native
- `passphrase_protected`: observed; true for every companion

