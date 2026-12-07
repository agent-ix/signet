---
id: signet_type_enrollment
title: Enrollment
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_enrolledkey', type: references}
  - {target: 'ix://agent-ix/signet/signet_local_policy_machine', type: references}
  - {target: 'ix://agent-ix/signet/FR-015', type: references}
---
# Enrollment

The signer policy's `enrollment.json`: one principal and its ordered keys, bound to the exact `allowed-signers` bytes beside it. Strict version 2; any other version or unknown field refuses, and no other version is read.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| version | Integer | 1..1 | min: 2, max: 2 |
| principal | String | 1..1 | nonEmpty |
| keys | EnrolledKey | 1..2 | |
| allowed_signers_digest | String | 1..1 | |

## Field Rules

- `keys`: signing order; exactly one primary, last; at most one companion, first
- `allowed_signers_digest`: sha256 of the allowed-signers file, one line per key in key order

