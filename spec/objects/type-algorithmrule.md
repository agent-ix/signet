---
id: signet_type_algorithmrule
title: AlgorithmRule
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_verifierpolicy', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_tier', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keytype', type: references}
---
# AlgorithmRule

What one approval must meet. A rule that no signature set could meet refuses when the policy is read.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| accepted_key_types | KeyType | 1..9 | |
| minimum_tier | Tier | 1..1 | |
| require_post_quantum | Boolean | 1..1 | |

## Field Rules

- `accepted_key_types`: unique; no rejected tier; at least one type at or above minimum_tier
- `minimum_tier`: classical_256 or classical_384
- `require_post_quantum`: when true, accepted_key_types holds a post_quantum_dual type

