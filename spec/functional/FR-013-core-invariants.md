---
id: FR-013
title: Invariants every operation holds
type: FR
relationships:
  - {target: 'ix://agent-ix/signet/US-001', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-006', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-009', type: satisfies}
  - {target: 'ix://agent-ix/signet/signet_session_contract', type: references}
  - {target: 'ix://agent-ix/signet/signet_signing_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_acceptance_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_errorlayer', type: references}
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
---
# FR-013: Invariants every operation holds

## Description

When Signet performs any operation, the core SHALL hold each invariant below through one guard.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-013-AC-1 | A claim Signet records or outputs about a key, signature or human action is observed from tool or verifier evidence, or is labelled declared. A chosen mode, a request or an operator statement never produces an observed value. | Test |
| FR-013-AC-2 | Every fact a guard relies on, being time window, tool, capability, helper, identity, claim, artifact presence and policy freshness, is read again inside the locked commit that uses it; a fact that changed after preparation refuses the commit. | Test |
| FR-013-AC-3 | Every state a crash at any write can leave offers an operation that completes the goal or archives the work, or names the manual reset. | Test |
| FR-013-AC-4 | Every user goal is completable from the command line and from the terminal view, and every artifact one step emits is accepted unchanged by the step that consumes it. | Test |
| FR-013-AC-5 | Every error has one code and names one layer that failed, as the ErrorCode and ErrorLayer types list them. No input or output failure is converted to a storage error without its site choosing the layer. | Test |
| FR-013-AC-6 | Status, listing, response, evidence export, trust export and acceptance inspection change no durable byte of existing state, and reconciliation of a verified or published session changes none. | Test |
| FR-013-AC-7 | No signature set is reported verified or accepted as an approval unless the flags the primary's enrolled mode promises were observed, as FR-003-AC-14 states, and every enrolled role's signature verified with its enrolled key type. | Test |

## Guards (Informative)

A test of each criterion fails when its guard is removed.

| Criterion | Single guard | What its test changes |
|---|---|---|
| FR-013-AC-1 | `Observed<T>` is constructed only by the tool and verifier modules; `Declared<T>` is a different type and renders as declared | a chosen mode that disagrees with the key |
| FR-013-AC-2 | the one session commit function re-reads its guard facts under the lock | each fact, between preparation and commit |
| FR-013-AC-3 | the one offered-operations function over saved kind and stage | a failure at every write |
| FR-013-AC-4 | typed step artifacts: `Request`, `Response`, public enrollment, policy pair, evidence | each artifact fed to its consumer through both interfaces |
| FR-013-AC-5 | no `From<std::io::Error>` for the error type; each site constructs its layer | an input or output failure at every site |
| FR-013-AC-6 | reads receive a session view that has no save operation | every read operation, comparing all bytes |
| FR-013-AC-7 | one `required_flags(role, mode)` used by verification and acceptance | each required flag, absent or unknown, and each role missing |

## Dependencies

[Core admission](FR-012-core-admission.md); [path matrix](../assurance/path-matrix.md).
