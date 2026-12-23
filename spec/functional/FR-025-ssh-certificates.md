---
id: FR-025
title: SSH certificates as key ownership evidence
type: FR
status: proposed
relationships:
  - {target: 'ix://agent-ix/signet/US-010', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-007', type: satisfies}
  - {target: 'ix://agent-ix/signet/FR-014', type: references}
  - {target: 'ix://agent-ix/signet/FR-019', type: references}
  - {target: 'ix://agent-ix/signet/FR-024', type: references}
  - {target: 'ix://agent-ix/signet/ADR-010', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_certifiedkeys', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_revocationlist', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_organisationpolicy', type: references}
---
# FR-025: SSH certificates as key ownership evidence

## Description

When a receiver trusts an SSH certificate authority, Signet SHALL accept a key set only through current certificates of that authority that name the person, the role, the mode and the class of every key.

## Behavior

`signet-ca` is the operator's program. It exchanges files and has no listener.

| Command | Effect |
|---|---|
| `challenge` | writes a one-time challenge for exact keys, or with `--renew N` for the keys of enrollment N |
| `request` | the person's step: one login and one signature from each key |
| `issue` | verifies the request (FR-024) and writes one certificate per key |
| `revoke` | revokes the serial and the key of every key of an enrollment |
| `publish` | writes the signed revocation list |

`ssh-keygen` creates and reads every certificate and revocation list. A
certificate has exactly one principal, the user type, an end, no critical option
and exactly these extensions, each named with the suffix `@agent-ix.dev`:

| Extension | Value |
|---|---|
| `signet-issuer`, `signet-subject` | the login's issuer and stable subject |
| `signet-account-kind` | `human`: the authority saw the signed role |
| `signet-role`, `signet-mode`, `signet-class` | the role, mode and declared class agreed at enrollment |
| `signet-device` | the device name; it is shown and decides nothing |

The class is what the person declared. It is not hardware evidence.

A certificate does not yield its key as a public key line. The credential is the
certificate together with that line, and OpenSSH must report the same
fingerprint for both. An approval is still a signature by the enrolled key over
the Request.

An authority directory of the receiver holds `organisation.json` and, for each
authority, the installed `revocations-NAME.json`. The [revocation list](../objects/type-revocationlist.md)
is signed by the authority under `signet.ca-revocations.v1` because an OpenSSH
list carries no signature. It names its number and the time the next list is due,
7 days later by default. A receiver whose list is late trusts no certificate of
that authority.

**Trust that ends.** An enrollment resolved from Bindings carries the interval
in which it is valid, its purpose, and the digest of each file it was resolved
from. Verification checks purpose and interval. The commit that consumes the
nonce checks them again and compares the files. An enrollment read from an
archive cannot consume a nonce.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-025-AC-1 | `issue` writes one certificate for each key of the verified request, with the values above, and with a life of 30 days unless the policy allows less. Every value it signs is a validated atom; a value with a line end, a quote or a space refuses before the authority key is used. | Test |
| FR-025-AC-2 | Renewal repeats the enrollment for the keys on record without a fingerprint from the operator. Another key, a changed companion, another subject and a revoked key refuse. | Test |
| FR-025-AC-3 | Revocation covers every certificate of the set and the plain keys. A list that is missing, unsigned, signed by another key, altered, late, malformed or numbered below the installed one refuses. | Test |
| FR-025-AC-4 | Resolve refuses a certificate of another authority, a host certificate, an altered one, one with no principal or two, no end, a critical option, a missing, repeated or unknown extension, reordered or injected text, and one whose key differs from the public key line. | Test |
| FR-025-AC-5 | The certified role, mode and account kind bind. A key certified for user verification that signs with touch alone refuses under a policy that also allows touch. An account that is not human refuses, and a companion certificate never serves as the primary. | Test |
| FR-025-AC-6 | A key set resolves as a set: one issuer, subject, principal and device, companion first, under the companion rules of FR-015. A platform primary without its companion, keys of two subjects and a role, mode and class that the policy does not list together refuse. | Test |
| FR-025-AC-7 | Trust is current at verification and again at the commit. An enrollment that expired, was revoked or whose files changed after it was resolved refuses and consumes nothing. Re-evaluation of an expired enrollment refuses. | Test |
| FR-025-AC-8 | Signet never reads the authority key. A stop at any step of `issue` never leads to a serial used twice, and without a terminal a protected authority key produces no certificate. | Test |

## Dependencies

[Trust hand-over](FR-014-public-enrollment.md) owns the import into a policy directory. [ADR-010](../architecture/ADR-010-ssh-certificate-authority.md) records why the authority is a program and not a service.
