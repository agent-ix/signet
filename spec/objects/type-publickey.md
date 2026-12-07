---
id: signet_type_publickey
title: PublicKey
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_publicenrollment', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keyrole', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_signermode', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keytype', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_authenticatorclass', type: references}
---
# PublicKey

The public facts of one enrolled key. Key type and mode are separate fields. The class is the approver's declaration. Unknown fields refuse.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| role | KeyRole | 1..1 | |
| mode | SignerMode | 1..1 | |
| key_type | KeyType | 1..1 | |
| declared_class | AuthenticatorClass | 1..1 | |
| fingerprint | String | 1..1 | |
| allowed_signers_line | String | 1..1 | |

## Field Rules

- `mode`: admits key_type and declared_class per FR-015
- `key_type`: not a rejected tier
- `fingerprint`: canonical OpenSSH SHA256 fingerprint
- `allowed_signers_line`: the canonical line of FR-015-AC-6 for the enrollment principal and this key; no other option and no comment

