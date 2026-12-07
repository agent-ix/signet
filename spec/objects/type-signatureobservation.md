---
id: signet_type_signatureobservation
title: SignatureObservation
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_acceptanceverdict', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keyrole', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keytype', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_tier', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_flags', type: references}
---
# SignatureObservation

What verification observed for one enrolled role. Observed fields come from OpenSSH output only; enrolled fields come from the receiver's own enrollment; nothing comes from the Response except the signature bytes.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| role | KeyRole | 1..1 | |
| present | Boolean | 1..1 | |
| signature_valid | Boolean | 1..1 | |
| principal_trusted | Boolean | 1..1 | |
| fingerprint | String | 0..1 | |
| observed_key_type | KeyType | 0..1 | |
| enrolled_key_type | KeyType | 1..1 | |
| key_type_matches | Boolean | 1..1 | |
| tier | Tier | 0..1 | |
| type_accepted | Boolean | 1..1 | |
| flags | Flags | 1..1 | |
| user_present | Boolean | 0..1 | |
| user_verified | Boolean | 0..1 | |
| required_flags_met | Boolean | 1..1 | |
| declared_class | AuthenticatorClass | 1..1 | |

## Field Rules

- `present`: the set held a signature for this role
- `signature_valid`: false when absent
- `principal_trusted`: trusted for this role as FR-003-AC-2 states; false when absent
- `fingerprint`: observed from the successful `-Y check-novalidate` record
- `observed_key_type`: observed from the successful `-Y check-novalidate` record, so an untrusted key still has one
- `flags`: of the successful `-Y verify` run; unknown otherwise
- `tier`: of the observed key type
- `type_accepted`: observed key type is in the rule's accepted list
- `required_flags_met`: always true for a companion
- `declared_class`: from the receiver's enrollment; declared, never observed

