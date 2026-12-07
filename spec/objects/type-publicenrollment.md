---
id: signet_type_publicenrollment
title: PublicEnrollment
type: value_object
object: value_object
---
# PublicEnrollment

What an approver hands to requesters and receivers. Strict version 1; unknown fields refuse. It holds public facts only: no handle, file path or native identity reference. The mode and class are the approver's declaration.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| version | Integer | 1..1 | min: 1, max: 1 |
| principal | String | 1..1 | nonEmpty |
| fingerprint | String | 1..1 | nonEmpty |
| mode | String | 1..1 | nonEmpty |
| declared_class | String | 1..1 | nonEmpty |
| allowed_signers_line | String | 1..1 | nonEmpty |
