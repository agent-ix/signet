---
id: FR-022
title: Identity token and provider transport
type: FR
status: proposed
relationships:
  - {target: 'ix://agent-ix/signet/US-010', type: satisfies}
  - {target: 'ix://agent-ix/signet/FR-019', type: references}
  - {target: 'ix://agent-ix/signet/ADR-009', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_organisationpolicy', type: references}
---
# FR-022: Identity token and provider transport

## Description

When Signet receives an OpenID Connect ID token, Signet SHALL accept it only as evidence from the one provider the receiver configured, for the one login the receiver asked for.

## Behavior

One function checks an ID token. Its inputs are the token bytes, the key set
the receiver fetched, the provider entry of the
[organisation policy](../objects/type-organisationpolicy.md), the expected
nonce, the instant the login was asked for and the receiver clock. It reads no
file, network or environment.

The `exp` claim is exclusive. A clock difference of at most 60 seconds is
allowed for `iat` and `auth_time` that lie after the receiver clock, and for
nothing else. A header that brings its own key (`jwk`, `jku`, `x5u`, `x5c`) is
ignored: only the configured key set supplies keys.

`acr` is the authentication context the provider signs. The receiver configures
the value it requires. The value `0` means that no authentication took place for
this login, so a policy that names `0` refuses to load. A provider with a
step-up flow can report a higher value for a login that showed no prompt. This
check therefore does not replace the challenge of FR-024.

Provider requests use HTTPS. HTTP is allowed only for a loopback IP literal.
Signet follows no redirect, uses no proxy from the environment, reads at most
1 MiB, and bounds each request to 15 seconds.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-022-AC-1 | A token verifies only under one key of the configured key set, found exactly once by `kid`, marked for signatures and fitting an algorithm the policy allows from ES256, RS256, PS256 and EdDSA. HMAC algorithms, `none`, an embedded key, an unknown critical header, and a missing, unknown or repeated `kid` refuse. | Test |
| FR-022-AC-2 | The issuer equals the configured issuer, the audience is exactly the configured client, an authorized party equals that client, and the payload type is `ID`. An access token, a channel token and another client's token refuse, and so does any claim that appears twice. | Test |
| FR-022-AC-3 | The receiver clock decides expiry. A token without `auth_time`, one that logged in before the challenge, one with another nonce, and one whose `acr` is missing, `0` or not the configured value refuse. A policy that requires `0` does not load. | Test |
| FR-022-AC-4 | A redirect, an answer over the size limit, plain HTTP to another host, an endpoint outside the issuer's origin and a discovery document that names another issuer refuse. A proxy in the environment receives nothing. The error body of an HTTP error status is read within the same limit. | Test |
| FR-022-AC-5 | No token, code, verifier or pending handle appears in an error, a log, a debug rendering or a process argument. Signet holds no client secret. | Test |

## Dependencies

[Identity adapters](FR-019-identity-adapters.md) define the evidence. [ADR-009](../architecture/ADR-009-identity-evidence.md) records the libraries and the provider findings.
