---
id: signet_type_grade
title: Grade
type: enumeration
object: enumeration
relationships:
  - {target: 'ix://agent-ix/signet/FR-017', type: references}
  - {target: 'ix://agent-ix/signet/signet_acceptance_machine', type: references}
---
# Grade

The graded verdict of one signature set against the receiver's enrollment and the rule in force. Exactly one value is chosen: the first row, in the order listed, whose condition holds. Only `approved` can be accepted. The ErrorCode column is the code acceptance reports for a set that is not approved.

## Values

| Value | Description |
|---|---|
| invalid_signature | A signature in the set fails OpenSSH cryptography over the exact Request bytes and namespace; code signature |
| key_type_mismatch | A valid signature's observed key type is absent or differs from the key type enrolled for its role; code identity |
| untrusted | A valid signature's principal or fingerprint is not the receiver's enrolled key for its role; code identity |
| presence_missing | A primary signature lacks a flag its enrolled mode requires; code presence |
| incomplete | A role the receiver's enrollment holds has no signature in the set, so a partial dual set is never approved; code signature |
| weak_algorithm | A signature's observed key type is not in the rule's accepted list, or its tier is rejected; code algorithm |
| below_policy | The set's tier is below the rule's minimum tier; code algorithm |
| post_quantum_missing | The rule requires post-quantum and no valid signature in the set has tier post_quantum_dual; code algorithm |
| approved | None of the above; every enrolled role has a valid, trusted, type-matching signature with its required flags and the rule is met |
