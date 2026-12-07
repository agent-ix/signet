---
id: signet_type_authenticatordeclaration
title: AuthenticatorDeclaration
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_authenticatorenrollment', type: references}
  - {target: 'ix://agent-ix/signet/FR-003', type: references}
---
# AuthenticatorDeclaration

What EA reports as declared for one verified signature key. Every field except `enrollment_commit` is always present; `enrollment_commit` is omitted when absent.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| declared | AuthenticatorClass | 1..1 | |
| role | KeyRole | 1..1 | |
| key_type | KeyType | 1..1 | |
| key_fingerprint | String | 1..1 | |
| enrollment_sha256 | String | 1..1 | |
| allowed_signers_sha256 | String | 1..1 | |
| enrollment_commit | String | 0..1 | |

## Field Rules

- `key_type`: the enrolled type
- `enrollment_commit`: omitted when absent

