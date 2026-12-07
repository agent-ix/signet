---
id: signet_type_verifierpolicy
title: VerifierPolicy
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/FR-016', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_algorithmrule', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_purposerule', type: references}
---
# VerifierPolicy

The receiver's algorithm policy, read from trusted local configuration and never from a Request, Response or public enrollment. Strict version 1, at most 64 KiB; unknown fields refuse. When the receiver selects none, the built-in default of FR-016 applies.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| version | Integer | 1..1 | min: 1, max: 1 |
| default_rule | AlgorithmRule | 1..1 | |
| purpose_rules | PurposeRule | 0..4 | |
| cut_over | Integer | 0..1 | |

## Field Rules

- `purpose_rules`: at most one per purpose kind
- `cut_over`: Unix seconds, min: 0, max: 9007199254740991. The instant from which every rule's require_post_quantum applies; before it, every other part of every configured rule already applies. It is compared with the evaluation instant the grading function is given. A cut-over in a policy where no rule sets require_post_quantum refuses

