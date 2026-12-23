---
id: FR-023
title: Keycloak phone approval refuses
type: FR
status: proposed
relationships:
  - {target: 'ix://agent-ix/signet/US-007', type: satisfies}
  - {target: 'ix://agent-ix/signet/FR-019', type: references}
  - {target: 'ix://agent-ix/signet/ADR-009', type: references}
---
# FR-023: Keycloak phone approval refuses

## Description

While stock Keycloak returns no signed echo of the approved transaction, Signet SHALL refuse phone approval through Keycloak before it sends anything.

## Behavior

A push profile is code, reviewed with a live test. It names the signed claims
that carry the message, the details and the consent of the person. The Keycloak
profile names none, so Start refuses as unsupported with three reasons:

| Reason | Finding for Keycloak 26.8.4 |
|---|---|
| `message_not_representable` | the binding message allows at most 50 characters and no space, quote or square bracket; every `summary64_v2` holds them |
| `details_not_carried` | the backchannel grant has no authorization details; a long value is dropped with no error |
| `no_independent_echo` | the ID token carries no message, details or consent, and a claim that can be configured repeats the client's own text |

A signature over a claim proves that the provider stored a text. It does not
prove that anyone saw it.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-023-AC-1 | Start through the Keycloak profile returns `unsupported` with all three reasons, and Signet has no network client for a push request. No field of the organisation policy changes this. | Test |
| FR-023-AC-2 | A validly signed Keycloak token that repeats the exact message and complete details in claims the client supplied gives no approval. | Test |
| FR-023-AC-3 | A token that a real Keycloak signed after a backchannel request gives no approval, for a person and for a service account. | Test |

## Dependencies

[Identity adapters](FR-019-identity-adapters.md) hold the echo requirement and state how an issuer qualifies.
