---
id: signet_type_decisionrecord
title: DecisionRecord
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/FR-019', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_response', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_certifiedkeys', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_revocationlist', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_organisationpolicy', type: references}
---
# DecisionRecord

Everything needed to judge one accepted decision again after certificates, keys and policies changed. The caller keeps the record and the anchor in two directories it chose separately. The anchor holds the SHA-256 digest of the record's bytes. A record without its anchor is not a decision.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| version | Integer | 1..1 | min: 1, max: 1 |
| decided_at | Integer | 1..1 | min: 0 |
| organisation | OrganisationPolicy | 1..1 | |
| renderer | String | 1..1 | nonEmpty |
| evidence | DecisionEvidence | 1..1 | |

## Field Rules

- `decided_at`: receiver clock of the decision. It is a recorded time and not a trusted signing time
- `renderer`: name and version of the renderer whose text the request binds
- `evidence`: tagged `kind`, one of the forms below. Each holds the receiver's audience

| Kind | Holds |
|---|---|
| `certificates` | the Response, the CertifiedKeys, the RevocationList and the verifier policy |
| `enrollment` | the Response, the receiver's own intake record and the verifier policy |
| `push` | the Request, the issuer and the expected subject, the original token, the provider's key set as fetched and its source |

A record is at most 1 MiB. One that a later reader could not judge is refused before its nonce is consumed.
