---
id: signet_type_revocationlist
title: RevocationList
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/FR-025', type: references}
---
# RevocationList

The signed revocation list of one certificate authority, as one strict JSON file. An OpenSSH key revocation list carries no signature of its own.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| version | Integer | 1..1 | min: 1, max: 1 |
| ca | String | 1..1 | nonEmpty |
| number | Integer | 1..1 | min: 1 |
| issued_at | Integer | 1..1 | min: 0 |
| next_update | Integer | 1..1 | min: 1 |
| krl_digest | String | 1..1 | nonEmpty |
| krl | String | 1..1 | nonEmpty |
| signature | String | 1..1 | nonEmpty |

## Field Rules

- `ca`: fingerprint of the authority key
- `next_update`: exclusive end of the list's use
- `krl`: the OpenSSH list as standard base64; the whole file is at most 1 MiB
- `signature`: SSHSIG by the authority key over the RFC 8785 form of the first six fields, namespace `signet.ca-revocations.v1`
