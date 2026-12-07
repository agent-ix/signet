---
id: signet_acceptance_machine
title: SignetResponseAcceptance
type: state_machine
object: state_machine
relationships:
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
---
# SignetResponseAcceptance

One verification of one Response by a receiver. Audience, clock, policy, tool and replay store belong to the receiver. Signature validity, principal trust, presence flags, declared class and display binding are separate facts. The presence flags required for acceptance come from the mode in the receiver's own enrollment, never from the Request or Response. The window is checked at admission and again in the commit that consumes the nonce, with the receiver's clock read at that commit. Inspection by reconciliation and export stops before `accept` and consumes nothing. Every path through these rows is listed in the [path matrix](../assurance/path-matrix.md).

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| statement_valid | Boolean | 1..1 | |
| audience_matches | Boolean | 1..1 | |
| inside_window | Boolean | 1..1 | |
| render_binding_matches | Boolean | 1..1 | |
| key_type_recognized | Boolean | 1..1 | |
| signature_valid | Boolean | 1..1 | |
| principal_trusted | Boolean | 1..1 | |
| mode_requires_presence | Boolean | 1..1 | |
| mode_requires_verification | Boolean | 1..1 | |
| presence_observed | Boolean | 1..1 | |
| verification_observed | Boolean | 1..1 | |
| single_use | Boolean | 1..1 | |
| nonce_unseen | Boolean | 1..1 | |
| clock_at_or_after_high_water | Boolean | 1..1 | |

## Invariants

### AdmitGuard

```quire
self.statement_valid and self.audience_matches and self.inside_window and self.render_binding_matches
```

### CryptographyGuard

```quire
self.key_type_recognized and self.signature_valid
```

### TrustGuard

```quire
self.principal_trusted
```

### PresenceGuard

```quire
(self.mode_requires_presence implies self.presence_observed) and (self.mode_requires_verification implies self.verification_observed)
```

### ConsumeGuard

```quire
self.inside_window and (self.single_use implies (self.nonce_unseen and self.clock_at_or_after_high_water))
```

## Operations

### admit

Pre: AdmitGuard

### check_signature

Pre: CryptographyGuard

### check_principal

Pre: TrustGuard

### check_presence

Pre: PresenceGuard

### accept

Pre: ConsumeGuard

### refuse

## States

| State | Description |
|---|---|
| received | Strict bounded Response decoded |
| admitted | Statement, audience, window and rendering binding hold |
| valid | OpenSSH confirms the signature over the exact bytes and namespace |
| trusted | The enrolled principal and exact fingerprint match local policy |
| attested | The flags OpenSSH observed satisfy the enrolled mode |
| accepted | Acceptance recorded; a single-use nonce is durably consumed |
| refused | A typed refusal or a report with accepted false; nothing is consumed |

## Transitions

| From | To | Trigger | Guard | Emits |
|---|---|---|---|---|
| received | admitted | admit | AdmitGuard | |
| admitted | valid | check_signature | CryptographyGuard | |
| valid | trusted | check_principal | TrustGuard | |
| trusted | attested | check_presence | PresenceGuard | |
| attested | accepted | accept | ConsumeGuard | |
| received | refused | refuse | | |
| admitted | refused | refuse | | |
| valid | refused | refuse | | |
| trusted | refused | refuse | | |
| attested | refused | refuse | | |

## Required Flags

The flags are those OpenSSH reports for the successful verification run. Absent, malformed or repeated flag records are unknown, and unknown satisfies no requirement. UP is user presence (`0x01`), UV is user verification (`0x04`).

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
  received --> admitted: admit
  admitted --> valid: check_signature
  valid --> trusted: check_principal
  trusted --> attested: check_presence
  attested --> accepted: accept [ConsumeGuard]
  received --> refused: refuse
  admitted --> refused: refuse
  valid --> refused: refuse
  trusted --> refused: refuse
  attested --> refused: refuse
```
