---
id: signet_type_appliedpolicy
title: AppliedPolicy
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_acceptanceverdict', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_policysource', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_verifierpolicy', type: references}
  - {target: 'ix://agent-ix/signet/FR-016', type: references}
---
# AppliedPolicy

Which policy and rule graded a set, and at what instant, so a verdict or an exported verdict shows the bar it was measured against.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| source | PolicySource | 1..1 | |
| policy_digest | String | 1..1 | |
| rule | String | 1..1 | |
| evaluated_at | Integer | 1..1 | min: 0, max: 9007199254740991 |
| post_quantum_deferred | Boolean | 1..1 | |

## Field Rules

- `policy_digest`: `sha256:` and lowercase hex of SHA-256 of RFC8785 of the decoded VerifierPolicy; the built-in default has the fixed digest of the golden vectors
- `rule`: exactly `built_in_default`, `configured_default`, or the purpose kind of the purpose rule that applied
- `evaluated_at`: the evaluation instant the grading function was given, in Unix seconds; the receiver clock for Signet's acceptance and re-evaluation
- `post_quantum_deferred`: the applied rule sets require_post_quantum and evaluated_at is before the policy's cut-over, so that requirement was not applied
