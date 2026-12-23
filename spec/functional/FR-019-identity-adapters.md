---
id: FR-019
title: Identity adapters
type: FR
status: proposed
relationships:
  - {target: 'ix://agent-ix/signet/US-007', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-010', type: satisfies}
  - {target: 'ix://agent-ix/signet/FR-001', type: references}
---
# FR-019: Identity adapters

## Description

Signet SHALL separate evidence about who controls a key from evidence of
approval. An organisation selects an adapter for ownership, phone approval or
both. The verifier applies the same policy to all adapters. An adapter returns
evidence and never an approval. FR-022 to FR-025 define the adapters that exist.

## Contract

The receiver supplies an immutable organisation policy revision. It lists
trusted provider identifiers (including tenant and issuer), verification
keys or trusted key sources, permitted algorithms, audiences, capabilities,
and the stable subjects allowed for each purpose. It maps local principals
to subjects and records the authority for human classification. An issuer
and subject pair is meaningful only within its configured scope.

| Operation | Input | Successful result |
|---|---|---|
| Resolve | Exact public key, or SSH certificate with its public key line, receiver evaluation instant, optional expected subject | Binding |
| Start | Expected subject, canonical statement and its exact summary64_v2 rendering | Pending handle with expiry and minimum poll interval |
| Poll | Opaque handle bound to the original request and organisation | Pending or Proof |

A Binding contains provider, stable subject ID, account kind (human,
nonhuman or unknown), exact credential digest, declared authenticator class
or unknown, role, signer mode, valid-from inclusive, valid-until exclusive and evidence digest.
Use UTC instants. Bound the interval by all applicable enrollment, certificate,
directory freshness and policy limits. A current observation starts at
collection and expires at the configured freshness limit. It establishes
no earlier ownership.

A Proof contains provider, stable subject ID, account kind, original signed
token bytes, issuer, audience, issue and expiry instants, and three separately
optional signed claims (authentication methods, echoed binding message and
authorization details). The details bind the full statement digest, purpose,
audience and single-use nonce. Absence remains explicit. The adapter maps
claims from authenticated bytes, never from its outgoing request. The
verifier checks that mapping against the signed evidence. There is no
provider-specific extension map. A claim whose text came from the client that
started the request is not an echo, even when the provider signed it.

Unsupported, unavailable, ambiguous, invalid, denied and expired are distinct
non-approving outcomes. Only pending may continue polling. A loss of contact
does not authorize a second push. Signet marks a request as started before the
adapter sends it, and a second Start for that request refuses. Keep handles, tokens and personal data
out of logs and public exports.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-019-AC-1 | An ownership-only adapter refuses Start and Poll. A push-only adapter refuses Resolve. An empty capability set fails configuration. No failure selects another provider. | Test |
| FR-019-AC-2 | Both paths require exactly one policy-authorized human for the organisation, provider, subject and purpose. Reject bots, agents, unknown or conflicting classifications, wrong tenants and renamed accounts matching only by display name or email. | Test |
| FR-019-AC-3 | Resolve checks the exact credential at the receiver instant. Reject ambiguous matches, stale snapshots, revoked bindings and the upper endpoint. Validate certificate authority, signature, principal, restrictions and validity before accepting a certificate. A declaration supplies no hardware evidence and ownership never replaces signature verification. | Test |
| FR-019-AC-4 | Start and final acceptance require a nonce and issued_at <= receiver time < expires_at. Start recomputes the FR-001 summary and sends it unchanged as the CIBA binding message with structured authorization details. Reject an over-budget rendering or unsupported request before dispatch. Poll enforces the interval, expiry and request association. Return pending on `slow_down` and increase the minimum interval by five seconds for all subsequent polls on that handle. Denial ends the request. | Test |
| FR-019-AC-5 | Require a qualified issuer and token profile proving affirmative authorization of this transaction. Authentication alone with matching signed echoes fails. Before approval, verify token signature under configured issuer keys and algorithm, token type, audience, subject, lifetime and required authentication methods. Require signed exact message and details matching the pending request. Reject missing, duplicate or conflicting claims and swapped handles. Atomically consume the nonce once under receiver replay policy. A matching short code alone cannot approve. | Test |
| FR-019-AC-6 | Archive the original signed token, authenticated issuer key set and provenance, policy revision, subject classification evidence, exact request, renderer version, response, decision and receiver evaluation time in an access-controlled integrity-protected record anchored independently of the submitted bundle. Retain only public verification keys. Offline replay after rotation verifies the record against that anchor and evaluates the captured policy and both statement and token lifetimes at the recorded instant. Missing or substituted evidence fails closed. Replay cannot authorize a new action or establish trusted signing time. | Test |
| FR-019-AC-7 | A deterministic fake with a fixed clock, fixture keys, scripted bindings and poll results exercises both paths without network or credentials. Run the same verifier cases for a human success, a bot, a fresh token at statement expiry, an authentication-only echo, repeated `slow_down`, an omitted echo, a changed digest with the same short code, repeated nonce and archived key rotation. Production policy cannot select the fake. | Test |

## Directory compatibility

The local adapter reads the existing allowed-signers line and trusted
enrollment snapshot unchanged. It preserves namespace checks and maps the
principal through receiver policy. A bare line cannot classify a person.

For [GitHub SSH signing keys](https://docs.github.com/en/rest/users/ssh-signing-keys),
resolve the configured account by stable numeric account ID, check the login
against that ID around the paginated lookup and match the exact public key.
The key record ID identifies a registration. Use the account ID for the
subject. Preserve the observed list and account mapping with the decision.
Registration alone leaves class and human status unknown. Neither directory
requires a push implementation or a change to its record format.

## Provider review

[CIBA Core](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0-final.html)
distinguishes a display message from the request handle.
[Rich Authorization Requests](https://www.rfc-editor.org/rfc/rfc9396.html)
supply structured details. Sending either field does not establish a signed
echo. Enable approval only after the configured issuer demonstrates AC-5.

An issuer qualifies in one reviewed change that adds a push profile in code, a
decision record and a live test. The test shows that:

1. the exact summary and the complete details are carried, or refused with an error, and never dropped;
2. when the client at the start, the approval device and the client at the poll supply different texts, only the device's text is signed;
3. a signed claim states consent to this transaction, and an ordinary login cannot produce it;
4. the push client can use no other flow, and the required authentication methods are signed.

No configuration selects or changes a profile.

| Source | Mapping and limit |
|---|---|
| [Keycloak administration guide](https://www.keycloak.org/docs/latest/server_admin/#_client_initiated_backchannel_authentication_grant) | Scope subjects to the realm issuer. The authentication channel handles the message. Keep the request ID inside the pending handle. Check signed output independently of channel success. Release 26.8.4 meets neither AC-4 nor AC-5, so FR-023 refuses it. |
| [Okta transactional verification](https://developer.okta.com/docs/guides/configure-ciba/) | Map the optional display message and poll interval to Start. A login hint routes the request. Compare the signed subject to the configured subject. |
| [Auth0 CIBA flow](https://auth0.com/docs/get-started/authentication-and-authorization-flow/client-initiated-backchannel-authentication-flow/user-authorization-with-ciba) | The documented message alphabet excludes the square brackets around the summary64_v2 code. Treat this profile as unsupported. Test that Start refuses without rewriting the summary or sending a push. A successful token response without signed transaction details remains insufficient. |
| [Microsoft Entra claims](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference) | Scope an object ID to its tenant or keep a pairwise subject within its application. A principal can be a service. Require independent human classification. This claims reference establishes no CIBA capability. |

## Dependencies

Use FR-001 for canonical statements and rendering, FR-002 for receiver time
and durable replay checks, and FR-005 for local enrollment. Phone approval
requires an issuer profile with documented transaction consent semantics.
