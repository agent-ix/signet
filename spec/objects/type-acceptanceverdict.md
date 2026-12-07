---
id: signet_type_acceptanceverdict
title: AcceptanceVerdict
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/FR-017', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_grade', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_signatureobservation', type: references}
  - {target: 'ix://agent-ix/signet/signet_acceptance_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_appliedpolicy', type: references}
---
# AcceptanceVerdict

The result of acceptance or re-evaluation of one Response. It holds one observation per role of the receiver's enrollment, in signing order, and the grade under the rule in force, and which policy and rule that was. `accepted` is true only when acceptance, not re-evaluation, graded the set approved and consumed its nonce.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| grade | Grade | 1..1 | |
| tier | Tier | 0..1 | |
| policy | AppliedPolicy | 1..1 | |
| grade_after_cut_over | Grade | 0..1 | |
| signatures | SignatureObservation | 1..2 | |
| display_digest_bound | Boolean | 1..1 | |
| window_open | Boolean | 1..1 | |
| helper_enrollment_trusted | Boolean | 1..1 | |
| trusted_display | Boolean | 1..1 | |
| accepted | Boolean | 1..1 | |

## Field Rules

- `tier`: highest tier among valid signatures; absent when none is valid
- `grade_after_cut_over`: present exactly when policy.post_quantum_deferred: the grade with the applied rule's require_post_quantum applied
- `signatures`: one per enrolled role, signing order
- `window_open`: by the receiver clock
- `helper_enrollment_trusted`: always false
- `trusted_display`: always false

