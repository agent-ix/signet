---
id: signet_type_enrollmentchallenge
title: EnrollmentChallenge
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/FR-024', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keyrole', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_signermode', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_authenticatorclass', type: references}
---
# EnrollmentChallenge

A verifier's one-time offer to enroll exactly the named keys. The verifier keeps its own copy and compares a request only with that copy.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| version | Integer | 1..1 | min: 1, max: 1 |
| authority | String | 1..1 | nonEmpty |
| issuer | String | 1..1 | nonEmpty |
| audience | String | 1..1 | nonEmpty |
| acr | String | 1..1 | nonEmpty |
| principal | String | 1..1 | nonEmpty |
| device | String | 1..1 | nonEmpty |
| challenge | String | 1..1 | nonEmpty |
| issued_at | Integer | 1..1 | min: 0 |
| expires_at | Integer | 1..1 | min: 1 |
| keys | ExpectedKey | 1..2 | |
| renews | Integer | 0..1 | min: 1 |

## Field Rules

- `challenge`: 32 random bytes as lower-case hexadecimal
- `expires_at`: 600 seconds after `issued_at`
- `keys`: signing order; each has `role`, `mode`, `declared_class` and `fingerprint`
- `renews`: the enrollment whose keys were copied; absent when the operator gave the fingerprints
