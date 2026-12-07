---
id: signet_type_publicenrollment
title: PublicEnrollment
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_publickey', type: references}
---
# PublicEnrollment

What an approver hands to requesters and receivers. Strict version 2; unknown fields and any other version refuse. It holds public facts only: no handle, file path or native identity reference. Modes and classes are the approver's declaration. The key list obeys the same order and role rules as Enrollment, and the never-sole rule of FR-015.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| version | Integer | 1..1 | min: 2, max: 2 |
| principal | String | 1..1 | nonEmpty |
| keys | PublicKey | 1..2 | |

## Field Rules

- `keys`: signing order; one primary, last

