---
id: signet_type_certifiedkeys
title: CertifiedKeys
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/FR-025', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_publicenrollment', type: references}
---
# CertifiedKeys

What `signet-ca issue` hands to the person and a receiver imports. Strict JSON; unknown fields refuse. It carries no authority of its own: the receiver's organisation policy names the certificate authority.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| version | Integer | 1..1 | min: 1, max: 1 |
| enrollment | PublicEnrollment | 1..1 | |
| credentials | Credential | 1..2 | |

## Field Rules

- `enrollment`: the claimed keys. A driver names the signer from it. It never decides trust, and Resolve refuses when it differs from the certificates
- `credentials`: signing order, one per key; each has `certificate` and `public_key`, one line each

A receiver stores it in a policy directory as `certified-signer.json` together with the canonical path of its authority directory.
