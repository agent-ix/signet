---
id: FR-013
title: Invariants every operation holds
type: FR
relationships:
  - {target: 'ix://agent-ix/signet/US-001', type: satisfies}
  - {target: 'ix://agent-ix/signet/signet_session_contract', type: references}
  - {target: 'ix://agent-ix/signet/signet_signing_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_acceptance_machine', type: references}
---
# FR-013: Invariants every operation holds

## Description

When Signet performs any operation, the core SHALL hold each invariant below through one guard.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-013-AC-1 | A claim Signet records or outputs about a key, signature or human action is observed from tool or verifier evidence, or is labelled declared. A chosen mode, a request or an operator statement never produces an observed value. | Test |
| FR-013-AC-2 | Every fact a guard relies on, being time window, tool, capability, identity, claim, artifact presence and policy freshness, is read again inside the locked commit that uses it; a fact that changed after preparation refuses the commit. | Test |
| FR-013-AC-3 | Every state a crash at any write can leave offers an operation that completes the goal or archives the work, or names the manual reset. | Test |
| FR-013-AC-4 | Every user goal is completable from the command line and from the terminal view, and every artifact one step emits is accepted unchanged by the step that consumes it. | Test |
| FR-013-AC-5 | Every error names the layer that failed: request, policy, identity, session, replay, tool, provider, device, output or terminal. No input or output failure is converted to a storage error without its site choosing the layer. | Test |
| FR-013-AC-6 | Status, listing, response, evidence export and acceptance inspection change no durable byte, and reconciliation of a verified or published session changes none. | Test |
| FR-013-AC-7 | No signature is reported verified or accepted as an approval unless the flags the enrolled mode promises were observed, as FR-003-AC-14 states. | Test |
| FR-013-AC-8 | The path matrix has a success row for every operation, a row for every machine transition and a refusal row for every guard that can refuse, and each row names its test; a missing transition, guard or named test fails the check. | Test |

## Guards And Tests (Informative)

Each test fails when its guard is removed. The tests are to be written with the code.

| Criterion | Single guard | Test |
|---|---|---|
| FR-013-AC-1 | `Observed<T>` is constructed only by the tool and verifier modules; `Declared<T>` is a different type and renders as declared | `a_declared_class_is_never_reported_as_observed` |
| FR-013-AC-2 | the one session commit function re-reads its guard facts under the lock | `a_fact_changed_after_preparation_refuses_at_commit` |
| FR-013-AC-3 | the one offered-operations function over saved kind and stage | `every_crash_point_leaves_an_offered_way_out` |
| FR-013-AC-4 | typed step artifacts: `Request`, `Response`, policy pair, evidence | `every_emitted_artifact_is_accepted_by_the_next_step` |
| FR-013-AC-5 | no `From<std::io::Error>` for the error type; each site constructs its layer | `every_injected_io_failure_names_its_layer` |
| FR-013-AC-6 | reads receive a session view that has no save operation | `read_operations_leave_every_byte_unchanged` |
| FR-013-AC-7 | one `required_flags(mode)` used by verification and acceptance | `a_signature_without_the_enrolled_flags_is_neither_verified_nor_accepted` |
| FR-013-AC-8 | the check reads the machine tables, the matrix and the test names | `path_matrix_covers_every_transition_guard_and_named_test` |

## Dependencies

[Core admission](FR-012-core-admission.md); [path matrix](../assurance/path-matrix.md).
