---
id: signet_local_policy_machine
title: SignetLocalPolicy
type: state_machine
object: state_machine
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_publicenrollment', type: references}
  - {target: 'ix://agent-ix/signet/signet_session_contract', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_certifiedkeys', type: references}
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
---
# SignetLocalPolicy

One policy directory holds at most one enrollment: one principal and its one or two keys, in one of three forms. A signer policy is `allowed-signers`, one line per key in key order, and the digest-bound `enrollment.json`, an Enrollment version 2 written by publication. A verifier policy is `allowed-signers` and the digest-bound `trusted-signer.json`, which holds the PublicEnrollment version 2 a receiver imported; it names no private path. A certified policy is the one file `certified-signer.json`: the [CertifiedKeys](type-certifiedkeys.md) a receiver imported and the path of its authority directory; every use resolves them again. A file of any other version is `damaged`. The state is read from the files, never from a session. Each file appears whole or not at all. Signet has no rotate, revoke or delete operation: a new identity needs a fresh directory, and a `damaged` directory is reset by hand.

Every path through these rows is listed in the [path matrix](../assurance/path-matrix.md).

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| directory_private | Boolean | 1..1 | |
| intent_durable | Boolean | 1..1 | |
| import_confirmed | Boolean | 1..1 | |
| file_matches_intent | Boolean | 1..1 | |
| pair_digest_bound | Boolean | 1..1 | |
| certificates_resolved | Boolean | 1..1 | |
| same_identity_later_end | Boolean | 1..1 | |

## Invariants

### WriteGuard

```quire
self.directory_private and (self.intent_durable or self.import_confirmed)
```

### BindGuard

```quire
self.directory_private and self.intent_durable and self.pair_digest_bound
```

### TrustGuard

```quire
self.directory_private and self.import_confirmed and self.file_matches_intent and self.pair_digest_bound
```

### CertifyGuard

```quire
self.directory_private and self.import_confirmed and self.certificates_resolved
```

### RenewGuard

```quire
self.directory_private and self.import_confirmed and self.certificates_resolved and self.same_identity_later_end
```

## Operations

### write_first_file

Pre: WriteGuard

### write_second_file

Pre: BindGuard

### write_trust_record

Pre: TrustGuard

### write_certified_record

Pre: CertifyGuard

### replace_certified_record

Pre: RenewGuard

### observe_damage

## States

| State | Description |
|---|---|
| absent | Neither file exists. A trust import also requires the directory to be fresh: missing, or holding nothing it would not leave (FR-014-AC-2) |
| incomplete | Exactly an allowed-signers file exists; only the publication or the trust import whose intent it matches may finish it |
| configured | A signer policy, digest-bound; authorizes signing, publication checks, verification and acceptance |
| verifier | A verifier policy, digest-bound; authorizes verification and acceptance only |
| certified | One certified record; authorizes verification and acceptance only, while its certificates resolve |
| damaged | Mismatched, malformed, symlinked, mixed or non-private content; every authorizing operation refuses |

## Transitions

| From | To | Trigger | Guard | Emits |
|---|---|---|---|---|
| absent | incomplete | write_first_file | WriteGuard | |
| incomplete | configured | write_second_file | BindGuard | |
| incomplete | verifier | write_trust_record | TrustGuard | |
| absent | damaged | observe_damage | | |
| incomplete | damaged | observe_damage | | |
| configured | damaged | observe_damage | | |
| verifier | damaged | observe_damage | | |
| absent | certified | write_certified_record | CertifyGuard | |
| certified | certified | replace_certified_record | RenewGuard | |
| certified | damaged | observe_damage | | |

## Diagram

```mermaid
stateDiagram-v2
  [*] --> absent
  absent --> incomplete: write_first_file
  incomplete --> configured: write_second_file
  incomplete --> verifier: write_trust_record
  absent --> damaged: observe_damage
  incomplete --> damaged: observe_damage
  configured --> damaged: observe_damage
  verifier --> damaged: observe_damage
  absent --> certified: write_certified_record
  certified --> certified: replace_certified_record
  certified --> damaged: observe_damage
```
