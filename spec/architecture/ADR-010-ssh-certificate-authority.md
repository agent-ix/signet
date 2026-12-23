---
id: ADR-010
title: SSH certificate authority as an operator program
type: ADR
relationships:
  - {target: 'ix://agent-ix/signet/FR-025', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-014', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-024', type: relates_to}
  - {target: 'ix://agent-ix/signet/ADR-009', type: relates_to}
  - {target: 'ix://agent-ix/signet/ADR-001', type: relates_to}
---
# ADR-010: SSH certificate authority as an operator program

## Status

Proposed.

## Context

Handing each approver's keys to each receiver does not scale past a few people. A certificate moves that work to one authority: a receiver trusts one key and learns the rest from certificates. OpenSSH defines the certificate and revocation formats and `ssh-keygen` implements both.

What `ssh-keygen` 10.2p1 and 10.6p2 do was measured:

- `-Y verify` accepts a certificate and reports none of its extensions. `-L` prints them and checks the authority's signature, and exits 0 for a certificate of any authority, for a host certificate, and for one with no principal, no end or an unknown critical option.
- `-L` prints a key id with a line end unchanged, so a hostile key id can imitate other fields.
- A certificate does not yield its key as a public key line. The fingerprint that `-L` prints equals the fingerprint of the key.
- A revocation by serial covers the certificate and not the plain key. A revocation list has no signature.
- 10.6p2 certifies the post-quantum companion key. 10.2p1 does not know that key type.

## Decision

`signet-ca` is a program an operator runs. Challenges, requests, certificates and lists are files. It has no listener.

`ssh-keygen` holds the authority key, prompts for its passphrase or touch, and makes every signature. Signet passes the path and never reads the file. The authority key signs only certificates and revocation lists that `signet-ca` made. An operator who uses the same key for other certificates breaks this assumption, and the reader's strict layout is then the only protection against imitated text.

Every value in a certificate is a validated atom, so none holds a line end or a space. The reader checks the authority line first, then accepts exactly one layout.

One certificate per key, one set per enrollment. The certificate states role, mode and class, because a receiver must know which presence flags to require. `human` in a certificate means that the authority saw the signed role at the login; the receiver's policy must also name the person as human.

A revocation names serials and key hashes. The authority signs a statement with the list's digest, number and next due time. A receiver installs a list through Signet, which refuses a lower number.

The ledger spends serials before the first certificate is made. An interrupted issue leaves an enrollment that was not completed, and the next one gets new serials.

## Consequences

The next due time is a duty: the authority signs a new list within 7 days, or every receiver stops trusting its certificates. A revocation takes effect when the receiver installs the list.

A receiver on an older OpenSSH cannot use a companion certificate, and the refusal names the tool.

An operator with the authority key can certify any key as any person. Signet cannot detect that.

## Alternatives Considered

- An HTTP service: it needs a listener, transport security, its own authentication and an authority key that signs unattended. No requirement needs it, and an unattended key is the most valuable thing an agent could reach.
- An SSH library that parses certificates: a second implementation of a format that `ssh-keygen` already owns, against ADR-001.
- Short certificates and no list: a stolen key would stay valid for the whole life, and renewal by login every day is not acceptable for a person.
- A directory of GitHub signing keys: it says that a key is listed now, and nothing about role, mode, class or person.
