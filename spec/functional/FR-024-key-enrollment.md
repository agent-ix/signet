---
id: FR-024
title: Key enrollment bound to one login
type: FR
status: proposed
relationships:
  - {target: 'ix://agent-ix/signet/US-010', type: satisfies}
  - {target: 'ix://agent-ix/signet/FR-014', type: references}
  - {target: 'ix://agent-ix/signet/FR-019', type: references}
  - {target: 'ix://agent-ix/signet/FR-022', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keybinding', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_enrollmentchallenge', type: references}
---
# FR-024: Key enrollment bound to one login

## Description

When a person enrolls signing keys through a login, the verifier SHALL bind the exact keys it already expects to that one login and to a signature from every key.

## Behavior

A login never selects a key. An agent on the person's machine can open the real
login page for its own key, and the person sees an ordinary login. So the
verifier first obtains the fingerprint, mode and class of each key over another
channel, as FR-014-AC-2 requires, and issues a one-time
[challenge](../objects/type-enrollmentchallenge.md) for exactly those keys. It
is valid for 10 minutes.

The person's side builds one [KeyBinding](../objects/type-keybinding.md) for the
whole key set. The login's nonce is the base64url SHA-256 digest of its RFC 8785
bytes. Each key signs the same bytes, companion first, under the namespace
`signet.key-enrollment.v1`. That namespace belongs to no Purpose, so such a
signature approves nothing.

The verifier checks in this order: the strict form of the request; its own open
challenge for this principal and device; the keys against the challenge and the
rules of FR-015; the ID token under keys the verifier itself fetched (FR-022);
that the token's subject is this principal's one human in policy and carries the
role `signet-human`; each key's signature with the flags its mode requires.
Under the ledger lock it then checks that the challenge is still open, consumes
it and writes the intake record.

A renewal challenge copies the principal, device and whole key set of an earlier
enrollment. It takes no fingerprint. Every other enrollment needs the
fingerprints from the other channel, and Signet tells the operator so.

The login uses the authorization code flow with PKCE S256, a loopback redirect
and `prompt=login`. The login client allows no other flow.

`EnrollmentEvidence` is the ownership adapter of a receiver that runs these
steps itself. It reads the intake record. Its Binding starts at intake and ends
at the freshness limit of the policy.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-024-AC-1 | The nonce and every key's signature cover the exact key set, principal, device, issuer and challenge. A changed field, a missing signature, keys out of signing order, another namespace or a missing presence flag refuses. | Test |
| FR-024-AC-2 | A challenge serves one principal, one device and the exact keys it names, once. A request that is valid in every other way but binds another key refuses, and so does another mode, class or role, a missing or extra companion, a second use, a use after its end and all but one of several concurrent uses. | Test |
| FR-024-AC-3 | The login requires PKCE S256, the returned `state` and issuer, and the configured `acr`. A silent login after the person logged in elsewhere refuses. The device and password grants of the login client refuse. | Test |
| FR-024-AC-4 | The verifier judges a token once, at intake, under keys it fetched. A request that brings a key set refuses. Resolve reads the intake record, so it succeeds after the token expired and refuses after the freshness limit or a revocation. | Test |
| FR-024-AC-5 | A renewal challenge holds exactly the keys, principal and device on record. It refuses for an enrollment that was not completed or has a revoked key. The enrollment that uses it refuses another subject than the one on record. | Test |

## Dependencies

[Public enrollment](FR-014-public-enrollment.md) owns the comparison over another channel. [Signature sets](FR-015-signature-sets.md) own the key roles.
