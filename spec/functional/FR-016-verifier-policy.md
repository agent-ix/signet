---
id: FR-016
title: Algorithm tiers and verifier policy
type: FR
relationships:
  - {target: 'ix://agent-ix/signet/US-001', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-007', type: satisfies}
  - {target: 'ix://agent-ix/signet/signet_type_tier', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keytype', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_verifierpolicy', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_algorithmrule', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_purposerule', type: references}
  - {target: 'ix://agent-ix/signet/signet_acceptance_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
---
# FR-016: Algorithm tiers and verifier policy

## Description

When a receiver grades a signature set, Signet SHALL judge its strength from the key types observed in its signatures against a verifier policy the receiver selected itself.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-016-AC-1 | One function maps each KeyType to the Tier its table states: post_quantum_dual for mldsa44_ed25519 and mldsa87_p384, classical_384 for ecdsa384_sk, classical_256 for ed25519, ecdsa, ecdsa_sk and ed25519_sk, rejected for rsa and dsa. A `-CERT` verification name has the tier of its key type. No certificate authority, declared class, statement time, log entry or signing time changes a tier. | Test |
| FR-016-AC-2 | A VerifierPolicy is decoded strictly: version 1, at most 64 KiB, no unknown or duplicate field. It refuses with code invalid and layer policy, before any verification command, when an accepted list is empty, repeats a type or holds a rejected-tier type; when a minimum tier is post_quantum_dual or rejected; when no accepted type is at or above the minimum tier; when require_post_quantum is set and no accepted type is post_quantum_dual; when two purpose rules name one purpose kind; when cut_over is outside 0..9007199254740991; or when cut_over is set and no rule sets require_post_quantum. | Test |
| FR-016-AC-3 | The verifier policy comes only from the receiver: a library argument, or in the command line the file named by `--verifier-policy`, then the file whose path `SIGNET_VERIFIER_POLICY` holds, then the file the named config names. A Request, Response, public enrollment or policy directory never selects or changes it. With none selected the built-in default applies. A selected file that is missing or invalid refuses; it never falls back to another source. | Test |
| FR-016-AC-4 | The built-in default rule accepts every key type whose tier is not rejected, listed in KeyType table order, has minimum tier classical_256 and does not require post-quantum; the built-in default policy has no purpose rules and no cut-over. | Test |
| FR-016-AC-5 | The rule in force is the purpose rule for the statement's purpose kind when one exists, else the default rule. A purpose rule replaces the default rule whole. A CLI denial has the purpose rule of cli_approval and none of its own. | Test |
| FR-016-AC-6 | The tier of a set is the highest tier among its valid signatures. A set whose tier is below the rule's minimum tier grades below_policy; under a rule requiring post-quantum, a set with no valid post_quantum_dual signature grades post_quantum_missing; a set holding any signature whose observed key type is outside the accepted list or of rejected tier grades weak_algorithm. A sole classical_256 signer therefore grades below_policy under minimum tier classical_384; an enrolled Secure Enclave key is never sole, so its signature without the companion's grades incomplete. | Test |
| FR-016-AC-7 | A cut-over delays only require_post_quantum. The configured accepted list, minimum tier and purpose rules apply at once, whatever the cut-over. With an evaluation instant before the cut-over, a rule's require_post_quantum is not applied, the verdict's policy has post_quantum_deferred true and grade_after_cut_over carries the grade with it applied; at or after the cut-over, or with none set, it is applied. Setting a cut-over never yields a grade weaker than the same policy without require_post_quantum. | Test |
| FR-016-AC-8 | Grading has no grandfathering input: the same Response, enrollment, policy and evaluation instant always give the same grade, whenever it was signed or first accepted. | Test |
| FR-016-AC-9 | The tier function, the algorithm rule with its checks, the deferral of a rule's post-quantum requirement before a cut-over, the strength judgment, the VerifierPolicy type with its checks and length bound, and the grading function belong to the pure observation baseline of FR-010, available with default features off; the byte decoder and the policy digest belong to its opt-in `policy` feature. Another verifier shares the rule, the deferral on a rule and the strength judgment without Signet's purpose kinds. The strength judgment alone decides weak_algorithm, below_policy, post_quantum_missing and the set tier; for each valid signature it takes either the observed key type, which gives its tier and must be in the accepted list, or a tier the verifier's own specification fixes, to which the accepted list does not apply. For each enrolled role the grading function takes the enrolled key type, fingerprint and required presence flags: Signet derives the flags from the role and the enrolled mode as FR-003-AC-14 states, and another verifier supplies its own. The grading function takes the evaluation instant as an explicit input and reads no clock; Signet's acceptance and re-evaluation pass the receiver clock, and another verifier passes the instant its own rules allow. The shared grading types hold no timestamp evidence. FR-017 reports detached evidence separately. | Test |
| FR-016-AC-10 | Every AcceptanceVerdict records the applied policy: its source, the digest of the decoded policy, the rule that applied, the evaluation instant and whether post-quantum was deferred. The evidence export carries that record unchanged. | Test |

## Dependencies

[Key types and roles](FR-015-signature-sets.md) record the enrolled key types. [Graded acceptance](FR-017-graded-acceptance.md) applies the rule. [ADR-006](../architecture/ADR-006-algorithm-tiers-and-verifier-policy.md) records the decisions.
