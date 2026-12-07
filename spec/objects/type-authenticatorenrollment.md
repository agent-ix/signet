---
id: signet_type_authenticatorenrollment
title: AuthenticatorEnrollment
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_authenticatorenrollmententry', type: references}
  - {target: 'ix://agent-ix/signet/FR-003', type: references}
---
# AuthenticatorEnrollment

The shared declared metadata EA reads beside its allowed-signers file. Protocol `engineering-assurance.authenticator-enrollment/v2`; any other protocol, including v1, refuses. Per principal: exactly one primary entry and at most one companion; a companion entry has a post_quantum_dual key type; a primary whose class is macos_se_biometric or windows_hello_tpm has a companion.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| protocol | String | 1..1 | |
| allowed_signers_sha256 | String | 1..1 | |
| entries | AuthenticatorEnrollmentEntry | 1..4096 | |

## Field Rules

- `protocol`: exactly engineering-assurance.authenticator-enrollment/v2
- `allowed_signers_sha256`: sha256 of the exact allowed-signers bytes
- `entries`: unique key_fingerprint

