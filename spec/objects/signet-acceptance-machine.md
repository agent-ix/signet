---
id: signet_acceptance_machine
title: SignetResponseAcceptance
type: state_machine
object: state_machine
relationships:
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_acceptanceverdict', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_grade', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_verifierpolicy', type: references}
  - {target: 'ix://agent-ix/signet/signet_nonce_machine', type: references}
---
# SignetResponseAcceptance

One verification of one Response by a receiver, in one of two modes. `accept` grades the signature set and consumes a single-use nonce for an approved set. `reevaluate` grades the set and stops at `graded`: it needs no open window, reads no replay store and consumes nothing, so an old approval can be graded again under today's rule. Inspection by reconciliation and export runs the `reevaluate` path. Audience, clock, enrollment, verifier policy, tool and replay store belong to the receiver. Signature validity, principal trust, observed key type, presence flags, declared class and display binding are separate facts of each signature. The presence flags required of the primary come from the mode in the receiver's own enrollment, never from the Request or Response; the companion requires none. Every enrolled role is observed in signing order, and a failing signature does not stop the observation of the next. In `accept` mode the window is checked at admission and again in the commit that consumes the nonce, with the receiver's clock read at that commit. Every path through these rows is listed in the [path matrix](../assurance/path-matrix.md).

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| consuming | Boolean | 1..1 | |
| statement_valid | Boolean | 1..1 | |
| audience_matches | Boolean | 1..1 | |
| inside_window | Boolean | 1..1 | |
| render_binding_matches | Boolean | 1..1 | |
| policy_valid | Boolean | 1..1 | |
| roles_enrolled_unique_and_ordered | Boolean | 1..1 | |
| enrolled_types_recognized | Boolean | 1..1 | |
| roles_remaining | Boolean | 1..1 | |
| grade_approved | Boolean | 1..1 | |
| single_use | Boolean | 1..1 | |
| nonce_unseen | Boolean | 1..1 | |
| clock_at_or_after_high_water | Boolean | 1..1 | |

## Field Rules

- `consuming`: true for accept, false for reevaluate
- `roles_remaining`: an enrolled role is not yet observed

## Invariants

### AdmitGuard

```quire
self.statement_valid and self.audience_matches and self.render_binding_matches and self.policy_valid and (self.consuming implies self.inside_window)
```

### SetShapeGuard

```quire
self.roles_enrolled_unique_and_ordered and self.enrolled_types_recognized
```

### NextRoleGuard

```quire
self.roles_remaining
```

### GradeGuard

```quire
not self.roles_remaining
```

### ConsumeGuard

```quire
self.consuming and self.grade_approved and self.inside_window and (self.single_use implies (self.nonce_unseen and self.clock_at_or_after_high_water))
```

## Operations

### admit

Pre: AdmitGuard

### open_set

Pre: SetShapeGuard

### observe_signature

Pre: NextRoleGuard

### grade

Pre: GradeGuard

### accept

Pre: ConsumeGuard

### refuse

## States

| State | Description |
|---|---|
| received | Strict bounded Response v2 decoded |
| admitted | Statement, audience, rendering binding and verifier policy hold; in accept mode the window is open |
| observing | Every entry's role is enrolled, no role repeats, entries are in signing order and the tool recognizes every enrolled key type; roles are being observed in signing order, a missing role as absent |
| graded | One observation per enrolled role and one Grade under the rule in force; the end of reevaluate, which consumes nothing |
| accepted | Grade approved; a single-use nonce is durably consumed |
| refused | A typed refusal, or a verdict with accepted false; nothing is consumed |

## Transitions

| From | To | Trigger | Guard | Emits |
|---|---|---|---|---|
| received | admitted | admit | AdmitGuard | |
| admitted | observing | open_set | SetShapeGuard | |
| observing | observing | observe_signature | NextRoleGuard | |
| observing | graded | grade | GradeGuard | |
| graded | accepted | accept | ConsumeGuard | |
| received | refused | refuse | | |
| admitted | refused | refuse | | |
| observing | refused | refuse | | |
| graded | refused | refuse | | |

## Observation Steps

Each `observe_signature` takes the next enrolled role and records one SignatureObservation:

1. Absent: the set has no entry for the role; the observation is `present` false and every observed field is empty.
2. Cryptography: `-Y check-novalidate` checks the entry's signature over the exact Request bytes in the purpose namespace; its success record gives the observed fingerprint and key type name.
3. Trust: `-Y verify` against the receiver's allowed-signers must exit zero with a record naming that observed fingerprint, which must be the one enrolled for this role.
4. Key type: the observed key type must equal the enrolled key type of this role, and its tier and accepted-list membership are recorded.
5. Flags: for the primary, the flags of the successful `-Y verify` run are compared with the enrolled mode's requirement.

A tool timeout, missing tool or oversized output in any step refuses the whole verification as FR-003-AC-5 states; it is never an observation.

## Grading

`grade` applies the Grade order to the observations and the rule in force (FR-016), and computes the set's tier as the highest tier among valid signatures. The receiver clock is the evaluation instant. The configured rule applies whole, except that before a set cut-over its require_post_quantum is deferred and the grade with it applied is reported beside the verdict. The verdict records the applied policy's source, digest, rule and evaluation instant. In accept mode, a grade other than approved leaves `graded` by `refuse`, returning the verdict with accepted false and the Grade's ErrorCode.

## Required Flags

The flags are those OpenSSH reports for the successful `-Y verify` run of the primary signature. Absent, malformed or repeated flag records are unknown, and unknown satisfies no requirement. UP is user presence (`0x01`), UV is user verification (`0x04`). A companion requires no flag and promises possession of its passphrase-protected key file.

| Enrolled mode | Required | What acceptance promises | What it does not promise |
|---|---|---|---|
| software | none | possession of the private key file | that any human was present |
| yubikey_touch | UP | the authenticator reported a user presence test | which human; that the human read the text |
| yubikey_uv | UP and UV | presence, and the authenticator verified the user by PIN or biometric | which human; that the human read the text |
| yubikey_no_touch | none | possession of a key held by the authenticator while it was connected | any human action: software on the signer's machine can obtain this signature silently |
| macos_native | UP | the provider reported user presence | biometric use: it is declared by the enrollment, since the provider does not set UV |

## Diagram

```mermaid
stateDiagram-v2
  [*] --> received
  received --> admitted: admit [AdmitGuard]
  admitted --> observing: open_set [SetShapeGuard]
  observing --> observing: observe_signature [NextRoleGuard]
  observing --> graded: grade [GradeGuard]
  graded --> accepted: accept [ConsumeGuard]
  received --> refused: refuse
  admitted --> refused: refuse
  observing --> refused: refuse
  graded --> refused: refuse
  graded --> [*]: reevaluate ends
```
