---
id: ADR-009
title: Identity evidence, Keycloak findings and libraries
type: ADR
relationships:
  - {target: 'ix://agent-ix/signet/FR-019', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-022', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-023', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-024', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-010', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/ADR-010', type: relates_to}
---
# ADR-009: Identity evidence, Keycloak findings and libraries

## Status

Proposed.

## Context

An organisation knows its people through an identity provider. Signet knows keys. A receiver needs to know which person controls a key, and an organisation would like a person to approve on a phone. Both answers come from systems outside Signet that say less than they seem to say.

Keycloak 26.8.4 was examined as the reference provider, by reading its source and by running it.

**A login proves a person, not a key.** An agent on the person's machine can open the real login page for its own key. The person sees an ordinary login.

**A login can be silent.** After a login to another application, a second login returned a token with the requested nonce and a fresh `auth_time`, and showed no form. Only `acr` differed: `0`, against `1` after a prompt. [AcrStore](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/authentication/authenticators/util/AcrStore.java) uses a recorded level first, so a realm with a step-up flow can report 1 or more for a silent login.

**A backchannel approval leaves no trace of what was approved.** Keycloak posts the request to one configured channel URL and believes the answer of whoever holds the bearer it sent. The ID token then names the user and carries no message, details, nonce or consent. The [binding message](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/protocol/oidc/grants/ciba/endpoints/BackchannelAuthenticationEndpoint.java) allows 50 characters from a set without space, quote and square bracket, so every `summary64_v2` refuses. [Rich authorization requests](https://github.com/keycloak/keycloak/blob/26.8.4/services/src/main/java/org/keycloak/protocol/oidc/grants/OAuth2GrantTypeBase.java) do not reach this grant, and a long parameter disappears with no error.

**Configuration can forge an echo.** A mapper or the `claims` parameter puts the client's own text into a signed claim. One route needs no approval at all. Only a mapper over the channel's callback repeats a text the client cannot set, and it needs a provider archive, a preview feature and a channel that does not exist.

## Decision

An adapter returns evidence: a Binding for a key or a Proof for an approval. It cannot return an approval, and its failure never selects another provider. The verifier applies one organisation policy to all evidence.

A login confirms keys that the verifier already expects. The verifier issues a challenge for exact fingerprints, modes, classes and roles that it obtained over another channel. The login's nonce and every key's signature cover the same statement. The configured `acr` refuses the silent login of an ordinary realm; the challenge limits what a silent login in a step-up realm could do to keys that were already agreed.

A token is judged once, at intake, under keys the verifier fetched. The intake record keeps the token and the keys, because Keycloak drops a removed key at once.

Push profiles are a closed set in code. Each names the signed claims that repeat what the approval device showed. The Keycloak profile names none and refuses before any request. A setting that named the claims would let a configuration mistake turn a client's own text into an approval.

Trust derived from evidence ends. The enrollment carries its interval, its purpose and the digests of the files it came from, and the commit that consumes the nonce checks them again. An old decision is judged from its record, whose type cannot be used to accept anything.

Libraries: `ureq` for HTTP and `jsonwebtoken` with `aws-lc-rs` for token signatures, behind features that are off by default. Signet turns off the library's own audience and time checks and applies FR-022.

## Consequences

Phone approval through Keycloak does not work until an issuer qualifies as FR-019 states. There is no backchannel client and no client secret to protect.

The strength of an enrollment is the strength of the channel that carried the fingerprint. For a key made on the machine where the agent runs, the person can read the fingerprint only on that machine. `trust import` has the same limit.

A step-up flow, another identity provider or Kerberos behind Keycloak may report an `acr` for a login with no prompt. That case is not tested.

## Alternatives Considered

- A setting for the echo claim and its source: nothing in a token shows where a claim came from, so the setting would be a statement of trust that nobody can check.
- Our own approval channel and a changed Keycloak: a custom server in Java, a phone app and a routing service, to replace a message limit.
- Binding a key by a login alone: the agent's key would be bound as easily as the person's.
- `reqwest`: it brings an asynchronous runtime into a synchronous product. `openidconnect`: far more surface than one flow with one check.
- Accepting a token again at each use: tokens end after minutes, and provider keys rotate.
